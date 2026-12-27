from __future__ import annotations

import json
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from .config import (
    JOB_RETENTION_MINUTES,
    JOBS_DIR,
    WORKER_THREADS,
)
from .models import (
    STAGE_LABELS,
    STAGE_PERCENT,
    ApkInspectionReport,
    JobResponse,
    JobStage,
    KeyMetadataSummary,
    LogEntry,
    ProtectionSettings,
    VerificationReport,
)
from .pipeline.inspector import inspect_apk
from .pipeline.protector import encrypt_dex_payloads, extract_all_dex_files
from .pipeline.rebuilder import rebuild_apk
from .pipeline.runtime_integrator import prepare_runtime_component
from .pipeline.signer import sign_apk
from .pipeline.verifier import verify_output_apk
from .security import safe_rmtree, sanitize_filename, shred_and_remove_file


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


def _iso(dt: datetime) -> str:
    return dt.isoformat()


@dataclass
class JobRecord:
    job_id: str
    owner_hash: str
    original_filename: str
    job_dir: Path
    input_apk_path: Path
    created_at: datetime
    updated_at: datetime
    expires_at: datetime
    status: str = "inspected"  # inspected | queued | processing | completed | failed
    stage: JobStage = JobStage.INSPECTING
    progress_percent: int = 22
    error_message: str | None = None
    inspection: ApkInspectionReport | None = None
    settings: dict[str, Any] | None = None
    key_metadata: KeyMetadataSummary | None = None
    verification: VerificationReport | None = None
    output_apk_path: Path | None = None
    logs: list[LogEntry] = field(default_factory=list)
    version: int = 0
    lock: threading.Lock = field(default_factory=threading.Lock)

    def add_log(self, level: str, stage: str, message: str) -> None:
        normalized_level = level if level in ("DEBUG", "INFO", "WARN", "ERROR") else "INFO"
        entry = LogEntry(
            timestamp=_iso(_utcnow()),
            level=normalized_level,  # type: ignore[arg-type]
            stage=stage,
            message=message,
        )
        with self.lock:
            self.logs.append(entry)
            self.updated_at = _utcnow()
            self.version += 1

    def set_stage(self, stage: JobStage, status: str | None = None) -> None:
        with self.lock:
            self.stage = stage
            if status is not None:
                self.status = status
            if stage in STAGE_PERCENT:
                self.progress_percent = STAGE_PERCENT[stage]
            self.updated_at = _utcnow()
            self.version += 1

    def to_response(self) -> JobResponse:
        with self.lock:
            verified = bool(self.verification and self.verification.verified)
            file_exists = bool(self.output_apk_path and self.output_apk_path.is_file())
            download_ready = (
                self.status == "completed" and verified and file_exists
            )
            return JobResponse(
                job_id=self.job_id,
                status=self.status,  # type: ignore[arg-type]
                stage=self.stage,
                stage_label=STAGE_LABELS.get(self.stage, self.stage.value.replace("_", " ").title()),
                progress_percent=self.progress_percent,
                created_at=_iso(self.created_at),
                updated_at=_iso(self.updated_at),
                expires_at=_iso(self.expires_at),
                original_filename=self.original_filename,
                error_message=self.error_message,
                inspection=self.inspection,
                settings=self.settings,
                key_metadata=self.key_metadata,
                verification=self.verification,
                download_ready=download_ready,
                download_url=f"/api/jobs/{self.job_id}/download" if download_ready else None,
                log_count=len(self.logs),
            )

    def get_logs(self, offset: int = 0) -> list[LogEntry]:
        with self.lock:
            return list(self.logs[offset:])


class JobManager:
    def __init__(self) -> None:
        self._jobs: dict[str, JobRecord] = {}
        self._lock = threading.Lock()
        self._executor = ThreadPoolExecutor(max_workers=WORKER_THREADS, thread_name_prefix="shield-worker")
        JOBS_DIR.mkdir(parents=True, exist_ok=True)

    def create_job(self, owner_hash: str, filename: str) -> JobRecord:
        job_id = uuid.uuid4().hex
        safe_name = sanitize_filename(filename)
        job_dir = JOBS_DIR / job_id
        job_dir.mkdir(parents=True, exist_ok=True)
        try:
            job_dir.chmod(0o700)
        except OSError:
            pass
        now = _utcnow()
        record = JobRecord(
            job_id=job_id,
            owner_hash=owner_hash,
            original_filename=safe_name,
            job_dir=job_dir,
            input_apk_path=job_dir / "input.apk",
            created_at=now,
            updated_at=now,
            expires_at=now + timedelta(minutes=JOB_RETENTION_MINUTES),
            stage=JobStage.UPLOADING,
            progress_percent=STAGE_PERCENT[JobStage.UPLOADING],
            status="inspected",
        )
        with self._lock:
            self._jobs[job_id] = record
        return record

    def get_job(self, job_id: str, owner_hash: str) -> JobRecord | None:
        with self._lock:
            record = self._jobs.get(job_id)
        if record is None or record.owner_hash != owner_hash:
            return None
        return record

    def list_jobs(self, owner_hash: str) -> list[JobResponse]:
        with self._lock:
            records = [r for r in self._jobs.values() if r.owner_hash == owner_hash]
        records.sort(key=lambda r: r.created_at, reverse=True)
        return [r.to_response() for r in records]

    def inspect_uploaded_job(self, record: JobRecord) -> ApkInspectionReport:
        record.add_log("INFO", JobStage.UPLOADING.value, f"Uploaded {record.original_filename} ({record.input_apk_path.stat().st_size:,} bytes).")
        record.set_stage(JobStage.INSPECTING, status="inspected")
        record.add_log("INFO", JobStage.INSPECTING.value, "Validating ZIP safety and inspecting APK structure...")
        report = inspect_apk(record.input_apk_path, display_filename=record.original_filename)
        with record.lock:
            record.inspection = report
            record.updated_at = _utcnow()
        record.add_log(
            "INFO",
            JobStage.INSPECTING.value,
            (
                f"Inspection complete: package={report.package_name or 'unknown'}, "
                f"DEX files={report.total_dex_files}, native libs={report.native_library_count}, "
                f"warnings={len(report.warnings)}."
            ),
        )
        self._persist_audit(record, "inspected")
        return report

    def enqueue_processing(
        self,
        record: JobRecord,
        settings: ProtectionSettings,
        custom_keystore_path: Path | None = None,
    ) -> None:
        # Store sanitized settings (never store passwords in job record or audit logs!).
        sanitized_settings = settings.model_dump(
            exclude={"keystore_password", "key_password"}
        )
        sanitized_settings["has_custom_keystore"] = custom_keystore_path is not None
        with record.lock:
            if record.status in ("queued", "processing"):
                raise ValueError("Job is already queued or processing.")
            record.settings = sanitized_settings
            record.error_message = None
            record.verification = None
            record.output_apk_path = None
            record.status = "queued"
            record.stage = JobStage.EXTRACTING
            record.updated_at = _utcnow()
            record.version += 1

        # Extract ephemeral credentials into closure, then wipe from model copy.
        ks_alias = settings.keystore_alias
        ks_pass = settings.keystore_password
        k_pass = settings.key_password

        record.add_log("INFO", "queued", "Job enqueued for background processing.")
        self._executor.submit(
            self._run_pipeline,
            record,
            settings,
            custom_keystore_path,
            ks_alias,
            ks_pass,
            k_pass,
        )

    def _run_pipeline(
        self,
        record: JobRecord,
        settings: ProtectionSettings,
        custom_keystore_path: Path | None,
        ks_alias: str | None,
        ks_pass: str | None,
        k_pass: str | None,
    ) -> None:
        work_dir = record.job_dir / "work"
        if work_dir.exists():
            safe_rmtree(work_dir)
        work_dir.mkdir(parents=True, exist_ok=True)
        try:
            work_dir.chmod(0o700)
        except OSError:
            pass

        def make_logger(stage: JobStage):
            def _log(level: str, msg: str) -> None:
                record.add_log(level, stage.value, msg)
            return _log

        try:
            inspection = record.inspection
            if inspection is None:
                record.set_stage(JobStage.INSPECTING, status="processing")
                inspection = inspect_apk(record.input_apk_path, display_filename=record.original_filename)
                with record.lock:
                    record.inspection = inspection

            if not inspection.has_manifest or inspection.total_dex_files == 0:
                raise ValueError("APK is missing AndroidManifest.xml or contains zero DEX files.")
            if inspection.is_split_apk:
                raise ValueError("Split APKs are not supported; upload a standalone monolithic APK.")

            bundle = None
            runtime = None

            # Stage 3: Extracting DEX files
            record.set_stage(JobStage.EXTRACTING, status="processing")
            if settings.enable_dex_protection:
                extracted = extract_all_dex_files(
                    record.input_apk_path,
                    work_dir / "extracted_dex",
                    log=make_logger(JobStage.EXTRACTING),
                )

                # Stage 4: Encrypting DEX payloads
                record.set_stage(JobStage.ENCRYPTING, status="processing")
                bundle = encrypt_dex_payloads(
                    extracted=extracted,
                    work_dir=work_dir / "protected",
                    inspection=inspection,
                    settings=settings,
                    log=make_logger(JobStage.ENCRYPTING),
                )
                with record.lock:
                    record.key_metadata = bundle.key_metadata
                self._persist_key_metadata(record, bundle.key_metadata)

                # Remove plaintext extracted DEX files once encrypted and verified.
                safe_rmtree(work_dir / "extracted_dex")

                # Stage 5: Generating runtime component
                record.set_stage(JobStage.GENERATING_RUNTIME, status="processing")
                runtime = prepare_runtime_component(
                    input_apk_path=record.input_apk_path,
                    work_dir=work_dir / "runtime",
                    log=make_logger(JobStage.GENERATING_RUNTIME),
                )
            else:
                record.add_log("WARN", JobStage.EXTRACTING.value, "DEX protection disabled; skipping extraction/encryption/runtime.")
                record.set_stage(JobStage.ENCRYPTING, status="processing")
                record.set_stage(JobStage.GENERATING_RUNTIME, status="processing")

            # Stage 6: Rebuilding APK
            record.set_stage(JobStage.REBUILDING, status="processing")
            unsigned_apk = work_dir / "unsigned.apk"
            aligned_apk = work_dir / "aligned.apk"
            rebuild_apk(
                input_apk_path=record.input_apk_path,
                unsigned_apk_path=unsigned_apk,
                aligned_apk_path=aligned_apk,
                bundle=bundle,
                runtime=runtime,
                enable_dex_protection=settings.enable_dex_protection,
                log=make_logger(JobStage.REBUILDING),
            )

            # Stage 7: Signing APK
            record.set_stage(JobStage.SIGNING, status="processing")
            stem = Path(record.original_filename).stem
            suffix = "shielded" if settings.enable_dex_protection else "rebuilt"
            out_name = f"{stem}-{suffix}.apk" if settings.apk_signing else f"{stem}-{suffix}-unsigned.apk"
            final_apk_path = record.job_dir / out_name
            signing_mode_used: str | None = None

            if settings.apk_signing:
                sign_result = sign_apk(
                    aligned_apk_path=aligned_apk,
                    output_apk_path=final_apk_path,
                    work_dir=work_dir / "signing",
                    min_sdk=inspection.min_sdk or 21,
                    signing_mode=settings.signing_mode,
                    custom_keystore_path=custom_keystore_path,
                    keystore_alias=ks_alias,
                    keystore_password=ks_pass,
                    key_password=k_pass,
                    log=make_logger(JobStage.SIGNING),
                )
                signing_mode_used = sign_result.signing_mode
            else:
                if custom_keystore_path is not None:
                    shred_and_remove_file(custom_keystore_path)
                final_apk_path.write_bytes(aligned_apk.read_bytes())
                record.add_log("WARN", JobStage.SIGNING.value, "APK signing disabled; output APK is unsigned.")

            # Stage 8: Verifying output
            record.set_stage(JobStage.VERIFYING, status="processing")
            if settings.output_verification:
                verification = verify_output_apk(
                    output_apk_path=final_apk_path,
                    original_inspection=inspection,
                    enable_dex_protection=settings.enable_dex_protection,
                    apk_signed=settings.apk_signing,
                    signing_mode_used=signing_mode_used,
                    log=make_logger(JobStage.VERIFYING),
                )
                with record.lock:
                    record.verification = verification
                    record.output_apk_path = final_apk_path if verification.verified else None
                if not verification.verified:
                    raise RuntimeError("Output APK failed verification checks. Download withheld.")
            else:
                from .models import VerificationCheck
                from .security import sha256_file

                verification = VerificationReport(
                    verified=True,
                    output_filename=final_apk_path.name,
                    output_size=final_apk_path.stat().st_size,
                    output_sha256=sha256_file(final_apk_path),
                    signing_mode_used=signing_mode_used,
                    checks=[
                        VerificationCheck(
                            name="Output APK verification",
                            status="not_performed",
                            detail="Verification was disabled by user setting.",
                        )
                    ],
                )
                with record.lock:
                    record.verification = verification
                    record.output_apk_path = final_apk_path
                record.add_log("WARN", JobStage.VERIFYING.value, "Output verification skipped per user setting.")

            # Stage 9: Completed
            record.set_stage(JobStage.COMPLETED, status="completed")
            record.add_log("INFO", JobStage.COMPLETED.value, f"Build ready: {final_apk_path.name} ({final_apk_path.stat().st_size:,} bytes).")
            self._persist_audit(record, "completed")
        except Exception as exc:
            if custom_keystore_path is not None:
                shred_and_remove_file(custom_keystore_path)
            err_msg = str(exc)
            with record.lock:
                record.error_message = err_msg
                record.status = "failed"
                record.stage = JobStage.FAILED
                record.updated_at = _utcnow()
                record.version += 1
            record.add_log("ERROR", JobStage.FAILED.value, f"Pipeline failed: {err_msg}")
            self._persist_audit(record, "failed")
        finally:
            # Remove intermediate working artifacts (including key.bin copy) once final APK is built.
            if (work_dir / "protected" / "key.bin").exists():
                shred_and_remove_file(work_dir / "protected" / "key.bin")
            safe_rmtree(work_dir)

    def _persist_key_metadata(self, record: JobRecord, meta: KeyMetadataSummary) -> None:
        meta_file = record.job_dir / "key_metadata.json"
        meta_file.write_text(meta.model_dump_json(indent=2), encoding="utf-8")
        try:
            meta_file.chmod(0o600)
        except OSError:
            pass

    def _persist_audit(self, record: JobRecord, event: str) -> None:
        audit_file = record.job_dir / "audit.log"
        entry = {
            "timestamp": _iso(_utcnow()),
            "job_id": record.job_id,
            "event": event,
            "filename": record.original_filename,
            "stage": record.stage.value,
            "package": record.inspection.package_name if record.inspection else None,
            "error": record.error_message,
        }
        with audit_file.open("a", encoding="utf-8") as f:
            f.write(json.dumps(entry) + "\n")

    def delete_job(self, job_id: str, owner_hash: str) -> bool:
        with self._lock:
            record = self._jobs.get(job_id)
            if record is None or record.owner_hash != owner_hash:
                return False
            self._jobs.pop(job_id, None)
        safe_rmtree(record.job_dir)
        return True

    def cleanup_expired(self) -> int:
        now = _utcnow()
        expired_ids: list[str] = []
        with self._lock:
            for jid, rec in self._jobs.items():
                if rec.expires_at <= now and rec.status not in ("queued", "processing"):
                    expired_ids.append(jid)
            removed = [self._jobs.pop(jid) for jid in expired_ids]
        for rec in removed:
            safe_rmtree(rec.job_dir)
        return len(removed)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)
