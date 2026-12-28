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
    DEFAULT_CHUNK_SIZE,
    JOB_RETENTION_MINUTES,
    JOBS_DIR,
    WORKER_THREADS,
)
from .crypto import STRONG_CRYPTO_NOTICE, PayloadRecord
from .models import (
    STAGE_LABELS,
    STAGE_PERCENT,
    ApkInspectionReport,
    JobResponse,
    JobStage,
    KeyMetadataSummary,
    LogEntry,
    ManifestRestorationReport,
    ProtectionEntryMetadata,
    ProtectionSettings,
    VerificationReport,
)
from .pipeline.arsc_protector import preview_apk_arsc, protect_arsc
from .pipeline.assets_protector import preview_apk_assets, protect_apk_assets
from .pipeline.inspector import inspect_apk
from .pipeline.manifest_protector import (
    MANIFEST_COMPATIBILITY_NOTICE,
    protect_manifest_payload,
    restore_manifest_apk,
)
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
    manifest_key_path: Path | None = None
    manifest_backup_map_path: Path | None = None
    manifest_record: PayloadRecord | None = None
    manifest_report: dict[str, Any] | None = None
    manifest_restoration: ManifestRestorationReport | None = None
    restored_apk_path: Path | None = None
    arsc_preview: dict[str, Any] | None = None
    arsc_report: dict[str, Any] | None = None
    arsc_string_key_path: Path | None = None
    arsc_mapping_path: Path | None = None
    assets_preview: dict[str, Any] | None = None
    assets_report: dict[str, Any] | None = None
    assets_key_path: Path | None = None
    assets_mapping_path: Path | None = None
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
            manifest_restore_ready = bool(
                download_ready
                and self.manifest_record is not None
                and self.manifest_key_path is not None
                and self.manifest_key_path.is_file()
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
                manifest_restoration=self.manifest_restoration,
                arsc_preview=self.arsc_preview,
                arsc_report=self.arsc_report,
                assets_preview=self.assets_preview,
                assets_report=self.assets_report,
                manifest_report=self.manifest_report,
                download_ready=download_ready,
                download_url=f"/api/jobs/{self.job_id}/download" if download_ready else None,
                manifest_restore_ready=manifest_restore_ready,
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
        arsc_preview: dict[str, Any] | None = None
        if report.has_resources_arsc:
            try:
                arsc_preview = preview_apk_arsc(record.input_apk_path)
            except Exception as exc:
                record.add_log("WARN", JobStage.INSPECTING.value, f"ARSC preview analysis skipped: {exc}")
        assets_preview: dict[str, Any] | None = None
        if report.asset_count > 0:
            try:
                assets_preview = preview_apk_assets(record.input_apk_path)
            except Exception as exc:
                record.add_log("WARN", JobStage.INSPECTING.value, f"Assets preview analysis skipped: {exc}")
        with record.lock:
            record.inspection = report
            record.arsc_preview = arsc_preview
            record.assets_preview = assets_preview
            record.updated_at = _utcnow()
        record.add_log(
            "INFO",
            JobStage.INSPECTING.value,
            (
                f"Inspection complete: package={report.package_name or 'unknown'}, "
                f"DEX files={report.total_dex_files}, native libs={report.native_library_count}, "
                f"assets={assets_preview.get('total_assets', 0) if assets_preview else 0}, "
                f"resource types={arsc_preview.get('total_resource_types', 0) if arsc_preview else 0}, "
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
            record.manifest_restoration = None
            record.restored_apk_path = None
            record.manifest_record = None
            record.manifest_report = None
            record.arsc_report = None
            record.assets_report = None
            record.status = "queued"
            record.stage = JobStage.EXTRACTING
            record.updated_at = _utcnow()
            record.version += 1

        # Remove any stale server-side keys/mappings from a prior build on this job.
        for stale in (
            record.manifest_key_path,
            record.manifest_backup_map_path,
            record.arsc_string_key_path,
            record.arsc_mapping_path,
            record.assets_key_path,
            record.assets_mapping_path,
        ):
            if stale is not None:
                shred_and_remove_file(stale)
        record.manifest_key_path = None
        record.manifest_backup_map_path = None
        record.arsc_string_key_path = None
        record.arsc_mapping_path = None
        record.assets_key_path = None
        record.assets_mapping_path = None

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

        server_keys_dir = record.job_dir / "keys"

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
            manifest_bundle = None
            arsc_bundle = None
            all_entries: list[ProtectionEntryMetadata] = []

            # Stage 3: Extracting selected files
            record.set_stage(JobStage.EXTRACTING, status="processing")
            if settings.enable_dex_protection:
                extracted = extract_all_dex_files(
                    record.input_apk_path,
                    work_dir / "extracted_dex",
                    log=make_logger(JobStage.EXTRACTING),
                )
            else:
                extracted = []
                record.add_log("INFO", JobStage.EXTRACTING.value, "DEX AES-256-GCM protection disabled; original DEX files will be preserved untouched.")

            # Stage 4: Encrypting selected payloads (DEX, Manifest, and/or RESOURCES.ARSC independently)
            record.set_stage(JobStage.ENCRYPTING, status="processing")
            if settings.enable_dex_protection:
                bundle = encrypt_dex_payloads(
                    extracted=extracted,
                    work_dir=work_dir / "protected",
                    inspection=inspection,
                    settings=settings,
                    log=make_logger(JobStage.ENCRYPTING),
                )
                all_entries.extend(bundle.key_metadata.entries)
                # Remove plaintext extracted DEX files once encrypted and verified.
                safe_rmtree(work_dir / "extracted_dex")

            if settings.enable_manifest_protection:
                manifest_bundle = protect_manifest_payload(
                    input_apk_path=record.input_apk_path,
                    work_dir=work_dir / "manifest_protected",
                    server_keys_dir=server_keys_dir,
                    chunk_size=DEFAULT_CHUNK_SIZE,
                    log=make_logger(JobStage.ENCRYPTING),
                )
                with record.lock:
                    record.manifest_key_path = manifest_bundle.key_path
                    record.manifest_backup_map_path = manifest_bundle.backup_map_path
                    record.manifest_record = manifest_bundle.record
                    record.manifest_report = dict(manifest_bundle.report_dict)
                mrec = manifest_bundle.record
                all_entries.append(
                    ProtectionEntryMetadata(
                        original_filename=mrec.original_filename,
                        protected_filename=mrec.protected_filename,
                        original_size=mrec.original_size,
                        protected_size=mrec.protected_size,
                        algorithm=mrec.algorithm,
                        key_id=mrec.key_id,
                        integrity_hash=mrec.integrity_hash,
                        encrypted_sha256=mrec.encrypted_sha256,
                        payload_type="manifest_axml",
                        order_index=mrec.order_index,
                        restoration_method="pre_install_rebuild",
                        chunk_size=mrec.chunk_size,
                    )
                )
            else:
                record.add_log("INFO", JobStage.ENCRYPTING.value, "AndroidManifest.xml AES-256-GCM protection disabled.")

            if settings.enable_arsc_protection:
                if not inspection.has_resources_arsc:
                    raise ValueError("APK does not contain resources.arsc.")
                arsc_name_on = bool(settings.arsc_full_safe or settings.arsc_name_obfuscation)
                arsc_str_on = bool(settings.arsc_full_safe or settings.arsc_string_obfuscation)
                arsc_meta_on = bool(settings.arsc_full_safe or settings.arsc_metadata_obfuscation)
                if not (arsc_name_on or arsc_str_on or arsc_meta_on):
                    raise ValueError("Select at least one RESOURCES.ARSC protection mode (Name, String, Metadata, or Full Safe).")
                arsc_bundle = protect_arsc(
                    input_apk_path=record.input_apk_path,
                    work_dir=work_dir / "arsc_protected",
                    server_keys_dir=server_keys_dir,
                    name_obfuscation=arsc_name_on,
                    string_obfuscation=arsc_str_on,
                    metadata_obfuscation=arsc_meta_on,
                    key_length=settings.key_length,
                    log=make_logger(JobStage.ENCRYPTING),
                )
                with record.lock:
                    record.arsc_string_key_path = arsc_bundle.string_key_path
                    record.arsc_mapping_path = arsc_bundle.mapping_path
                    record.arsc_report = dict(arsc_bundle.report_dict)
                if arsc_bundle.string_record is not None:
                    srec = arsc_bundle.string_record
                    all_entries.append(
                        ProtectionEntryMetadata(
                            original_filename=srec.original_filename,
                            protected_filename=srec.protected_filename,
                            original_size=srec.original_size,
                            protected_size=srec.protected_size,
                            algorithm=srec.algorithm,
                            key_id=srec.key_id,
                            integrity_hash=srec.integrity_hash,
                            encrypted_sha256=srec.encrypted_sha256,
                            payload_type="binary",
                            order_index=srec.order_index,
                            restoration_method="pre_install_rebuild",
                            chunk_size=srec.chunk_size,
                        )
                    )

            assets_bundle = None
            if settings.enable_assets_protection:
                assets_bundle = protect_apk_assets(
                    input_apk_path=record.input_apk_path,
                    work_dir=work_dir / "assets_protected",
                    server_keys_dir=server_keys_dir,
                    algorithm=settings.assets_algorithm,
                    key_length=settings.key_length,
                    unreadable_dirs=settings.assets_unreadable_dirs,
                    randomize_names=settings.assets_randomize_names,
                    encrypt_contents=settings.assets_encrypt_contents,
                    runtime_decryption=settings.assets_runtime_decryption,
                    secure_temp_cache=settings.assets_secure_temp_cache,
                    verify_integrity=settings.assets_verify_integrity,
                    unicode_dirs=settings.assets_unicode_dirs,
                    ascii_compat_mode=settings.assets_ascii_compat_mode,
                    log=make_logger(JobStage.ENCRYPTING),
                )
                with record.lock:
                    record.assets_key_path = assets_bundle.server_key_path
                    record.assets_mapping_path = assets_bundle.server_mapping_path
                    record.assets_report = dict(assets_bundle.report_dict)

            # Determine restoration mode label across all combinations.
            mode_parts: list[str] = []
            if settings.enable_dex_protection:
                mode_parts.append("runtime_classloader")
            if settings.enable_manifest_protection:
                mode_parts.append("pre_install_rebuild")
            if settings.enable_arsc_protection:
                mode_parts.append("arsc_table_obfuscation")
            if settings.enable_assets_protection:
                mode_parts.append("protected_asset_manager" if settings.assets_runtime_decryption else "assets_vault")
            restoration_mode = "+".join(mode_parts) if mode_parts else "none"

            # Build sanitized metadata summary (NEVER contains raw encryption key bytes).
            combined_meta = KeyMetadataSummary(
                algorithm=settings.algorithm,
                security_classification="AUTHENTICATED_ENCRYPTION",
                security_notice=STRONG_CRYPTO_NOTICE,
                key_length=32,
                key_id=bundle.key_id if bundle else (manifest_bundle.key_id if manifest_bundle else None),
                key_sha256=bundle.key_sha256 if bundle else None,
                dex_key_id=bundle.key_id if bundle else None,
                manifest_key_id=manifest_bundle.key_id if manifest_bundle else None,
                unique_per_build=settings.unique_key_per_build,
                dex_protected=settings.enable_dex_protection,
                manifest_protected=settings.enable_manifest_protection,
                payload_count=len(all_entries),
                chunk_size=DEFAULT_CHUNK_SIZE,
                restoration_mode=restoration_mode,
                manifest_compatibility_note=MANIFEST_COMPATIBILITY_NOTICE if settings.enable_manifest_protection else None,
                entries=all_entries,
                created_at=_iso(_utcnow()),
            )
            with record.lock:
                record.key_metadata = combined_meta
            self._persist_key_metadata(record, combined_meta)

            protection_meta_path: Path | None = None
            if settings.enable_dex_protection or settings.enable_manifest_protection:
                protection_meta_path = work_dir / "protection_meta.json"
                # Sanitized copy stored inside APK assets/shield/protection_meta.json (zero raw keys).
                sanitized_export = {
                    "schemaVersion": 2,
                    "algorithm": settings.algorithm,
                    "securityClassification": "AUTHENTICATED_ENCRYPTION",
                    "securityNotice": STRONG_CRYPTO_NOTICE,
                    "dexProtected": settings.enable_dex_protection,
                    "manifestProtected": settings.enable_manifest_protection,
                    "arscProtected": settings.enable_arsc_protection,
                    "assetsProtected": settings.enable_assets_protection,
                    "restorationMode": restoration_mode,
                    "entries": [e.model_dump() for e in all_entries],
                }
                protection_meta_path.write_text(json.dumps(sanitized_export, indent=2), encoding="utf-8")

            # Stage 5: Generating runtime component (only when DEX protection is enabled)
            record.set_stage(JobStage.GENERATING_RUNTIME, status="processing")
            if settings.enable_dex_protection:
                runtime = prepare_runtime_component(
                    input_apk_path=record.input_apk_path,
                    work_dir=work_dir / "runtime",
                    log=make_logger(JobStage.GENERATING_RUNTIME),
                )
            else:
                record.add_log(
                    "INFO",
                    JobStage.GENERATING_RUNTIME.value,
                    "Runtime DEX stub not needed (DEX AES-256-GCM protection disabled).",
                )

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
                manifest_bundle=manifest_bundle,
                enable_manifest_protection=settings.enable_manifest_protection,
                protection_meta_path=protection_meta_path,
                arsc_bundle=arsc_bundle,
                enable_arsc_protection=settings.enable_arsc_protection,
                assets_bundle=assets_bundle,
                enable_assets_protection=settings.enable_assets_protection,
                log=make_logger(JobStage.REBUILDING),
            )
            if arsc_bundle is not None:
                arsc_bundle.report_dict["apk_rebuild_status"] = "pass"

            # Stage 7: Signing APK
            record.set_stage(JobStage.SIGNING, status="processing")
            stem = Path(record.original_filename).stem
            suffix_parts: list[str] = []
            if settings.enable_dex_protection:
                suffix_parts.append("shielded")
            if settings.enable_manifest_protection:
                suffix_parts.append("manifest-gcm")
            if settings.enable_arsc_protection:
                suffix_parts.append("arsc-obf")
            if settings.enable_assets_protection:
                suffix_parts.append("assets-enc")
            suffix = "-".join(suffix_parts) if suffix_parts else "rebuilt"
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
                    enable_manifest_protection=settings.enable_manifest_protection,
                    manifest_key_path=manifest_bundle.key_path if manifest_bundle else None,
                    manifest_record=manifest_bundle.record if manifest_bundle else None,
                    enable_arsc_protection=settings.enable_arsc_protection,
                    arsc_string_key_path=arsc_bundle.string_key_path if arsc_bundle else None,
                    arsc_string_record=arsc_bundle.string_record if arsc_bundle else None,
                    enable_assets_protection=settings.enable_assets_protection,
                    assets_server_key_path=assets_bundle.server_key_path if assets_bundle else None,
                    assets_algorithm=settings.assets_algorithm,
                    log=make_logger(JobStage.VERIFYING),
                )
                checks_map = {c.name: c.status for c in verification.checks}
                if arsc_bundle is not None:
                    arsc_bundle.report_dict["reference_validation_status"] = checks_map.get(
                        "RESOURCES.ARSC integrity & references", "not_performed"
                    )
                    arsc_bundle.report_dict["aapt2_resource_status"] = checks_map.get(
                        "aapt2 resource table validation", "not_performed"
                    )
                    arsc_bundle.report_dict["apk_signature_status"] = checks_map.get(
                        "APK signature verification", "not_performed"
                    )
                    arsc_bundle.report_dict["installation_test_status"] = "not_performed"
                if assets_bundle is not None:
                    assets_bundle.report_dict["verification_status"] = checks_map.get(
                        "Protected assets integrity & restoration", "not_performed"
                    )
                    assets_bundle.report_dict["apk_signature_status"] = checks_map.get(
                        "APK signature verification", "not_performed"
                    )
                if manifest_bundle is not None:
                    badging_st = checks_map.get("aapt2 badging validation", "not_performed")
                    manifest_bundle.report_dict["tool_compatibility"]["aapt2_dump_badging"] = (
                        "pass" if badging_st == "pass" else ("fail" if badging_st == "fail" else "not_tested")
                    )
                    manifest_bundle.report_dict["visible_in_root_manifest"]["dex_runtime_wrapper_injected"] = bool(
                        settings.enable_dex_protection
                    )
                    manifest_bundle.report_dict["encrypted_backup"]["exact_byte_restoration_verified"] = (
                        checks_map.get("Protected AndroidManifest.xml payload integrity") == "pass"
                    )
                with record.lock:
                    record.verification = verification
                    record.output_apk_path = final_apk_path if verification.verified else None
                    if arsc_bundle is not None:
                        record.arsc_report = dict(arsc_bundle.report_dict)
                    if assets_bundle is not None:
                        record.assets_report = dict(assets_bundle.report_dict)
                    if manifest_bundle is not None:
                        record.manifest_report = dict(manifest_bundle.report_dict)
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
                    if arsc_bundle is not None:
                        arsc_bundle.report_dict["reference_validation_status"] = "not_performed"
                        arsc_bundle.report_dict["apk_signature_status"] = "not_performed"
                        record.arsc_report = dict(arsc_bundle.report_dict)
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
            # Remove intermediate working artifacts (including split key share copies) once final APK is built.
            for tmp_share in (work_dir / "protected" / "k_a.dat", work_dir / "protected" / "k_b.dat"):
                if tmp_share.exists():
                    shred_and_remove_file(tmp_share)
            safe_rmtree(work_dir)

    def restore_job_manifest(
        self,
        record: JobRecord,
        signing_mode: str = "test_keystore",
        custom_keystore_path: Path | None = None,
        keystore_alias: str | None = None,
        keystore_password: str | None = None,
        key_password: str | None = None,
    ) -> ManifestRestorationReport:
        with record.lock:
            protected_apk = record.output_apk_path
            manifest_key = record.manifest_key_path
            manifest_rec = record.manifest_record
            min_sdk = record.inspection.min_sdk if record.inspection and record.inspection.min_sdk else 21
            stem = Path(record.original_filename).stem

        if protected_apk is None or not protected_apk.is_file():
            raise ValueError("Protected APK is not available.")
        if manifest_key is None or not manifest_key.is_file() or manifest_rec is None:
            raise ValueError("Manifest AES-256-GCM protection was not enabled or server-side key has expired.")

        restore_work = record.job_dir / "restore_work"
        if restore_work.exists():
            safe_rmtree(restore_work)
        restore_work.mkdir(parents=True, exist_ok=True)
        restored_apk = record.job_dir / f"{stem}-manifest-restored.apk"

        def _log(level: str, msg: str) -> None:
            record.add_log(level, "manifest_restore", msg)

        try:
            result = restore_manifest_apk(
                protected_apk_path=protected_apk,
                manifest_key_path=manifest_key,
                manifest_record=manifest_rec,
                output_apk_path=restored_apk,
                work_dir=restore_work,
                min_sdk=min_sdk,
                signing_mode=signing_mode,
                custom_keystore_path=custom_keystore_path,
                keystore_alias=keystore_alias,
                keystore_password=keystore_password,
                key_password=key_password,
                log=_log,
            )
            report = ManifestRestorationReport(
                **result,
                download_url=f"/api/jobs/{record.job_id}/download-restored",
            )
            with record.lock:
                record.manifest_restoration = report
                record.restored_apk_path = restored_apk
                record.updated_at = _utcnow()
                record.version += 1
            self._persist_audit(record, "manifest_restored")
            return report
        finally:
            safe_rmtree(restore_work)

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
        for p in (
            record.manifest_key_path,
            record.manifest_backup_map_path,
            record.arsc_string_key_path,
            record.arsc_mapping_path,
            record.assets_key_path,
            record.assets_mapping_path,
        ):
            if p is not None:
                shred_and_remove_file(p)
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
            for p in (
                rec.manifest_key_path,
                rec.manifest_backup_map_path,
                rec.arsc_string_key_path,
                rec.arsc_mapping_path,
                rec.assets_key_path,
                rec.assets_mapping_path,
            ):
                if p is not None:
                    shred_and_remove_file(p)
            safe_rmtree(rec.job_dir)
        return len(removed)

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)
