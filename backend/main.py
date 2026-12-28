from __future__ import annotations

import asyncio
import json
import shutil
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from .config import (
    CLEANUP_INTERVAL_SECONDS,
    FRONTEND_DIR,
    JOB_RETENTION_MINUTES,
    MAX_UPLOAD_SIZE_BYTES,
    discover_toolchain,
    ensure_dirs,
)
from .crypto import list_ciphers
from .jobs import JobManager
from .models import STAGE_ORDER, JobResponse, ProtectionSettings
from .sample_builder import SAMPLE_TYPES, build_sample_apk
from .security import (
    ZipSecurityError,
    extract_session_token,
    generate_session_token,
    hash_session_token,
    sanitize_filename,
    set_session_cookie,
    shred_and_remove_file,
)

job_manager = JobManager()


async def _cleanup_loop() -> None:
    while True:
        await asyncio.sleep(CLEANUP_INTERVAL_SECONDS)
        try:
            job_manager.cleanup_expired()
        except Exception:
            pass


@asynccontextmanager
async def lifespan(_app: FastAPI):
    ensure_dirs()
    cleanup_task = asyncio.create_task(_cleanup_loop())
    try:
        yield
    finally:
        cleanup_task.cancel()
        job_manager.shutdown()


app = FastAPI(
    title="APK Shield Studio API",
    version="2.0.0",
    description="APK AES-256-GCM authenticated encryption, runtime in-memory decryption, signing, and verification platform.",
    lifespan=lifespan,
)


def _get_or_create_session(request: Request, response: Response | None = None) -> tuple[str, str, bool]:
    existing = extract_session_token(request)
    if existing:
        return existing, hash_session_token(existing), False
    new_tok = generate_session_token()
    if response is not None:
        set_session_cookie(response, new_tok)
    return new_tok, hash_session_token(new_tok), True


def _require_owner_hash(request: Request) -> str:
    token = extract_session_token(request)
    if not token:
        raise HTTPException(status_code=404, detail="Job not found.")
    return hash_session_token(token)


@app.get("/api/health")
async def health():
    tc = discover_toolchain()
    return {
        "status": "ok",
        "toolchain": tc.as_dict(),
        "limits": {
            "max_upload_bytes": MAX_UPLOAD_SIZE_BYTES,
            "max_upload_mb": round(MAX_UPLOAD_SIZE_BYTES / (1024 * 1024)),
            "retention_minutes": JOB_RETENTION_MINUTES,
        },
        "ciphers": list_ciphers(),
        "stages": [
            {"id": stage.value, "label": label, "percent": pct}
            for stage, label, pct in STAGE_ORDER
        ],
        "samples": SAMPLE_TYPES,
        "security_notice": (
            "All payloads are encrypted with authenticated AES-256-GCM (256-bit key, 128-bit GCM tag, "
            "package-bound split-share key derivation, no DEX magic in encrypted payloads). "
            "Live Android device/emulator execution cannot be performed on this server."
        ),
    }


@app.post("/api/session")
async def create_session(request: Request, response: Response):
    token, _owner_hash, created = _get_or_create_session(request, response)
    set_session_cookie(response, token)
    return {"created": created, "retention_minutes": JOB_RETENTION_MINUTES}


@app.post("/api/upload", response_model=JobResponse)
async def upload_apk(request: Request, response: Response, file: UploadFile = File(...)):
    token, owner_hash, _ = _get_or_create_session(request, response)
    set_session_cookie(response, token)

    filename = sanitize_filename(file.filename or "uploaded.apk")
    if not filename.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Only .apk files are accepted.")

    record = job_manager.create_job(owner_hash=owner_hash, filename=filename)
    total_written = 0
    try:
        with record.input_apk_path.open("wb") as out:
            while True:
                chunk = await file.read(1024 * 1024)
                if not chunk:
                    break
                total_written += len(chunk)
                if total_written > MAX_UPLOAD_SIZE_BYTES:
                    raise HTTPException(
                        status_code=413,
                        detail=f"Uploaded APK exceeds maximum size limit ({MAX_UPLOAD_SIZE_BYTES // (1024 * 1024)} MB).",
                    )
                out.write(chunk)
        if total_written == 0:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")

        job_manager.inspect_uploaded_job(record)
        return record.to_response()
    except HTTPException:
        job_manager.delete_job(record.job_id, owner_hash)
        raise
    except ZipSecurityError as exc:
        job_manager.delete_job(record.job_id, owner_hash)
        raise HTTPException(status_code=400, detail=f"APK safety check failed: {exc}")
    except Exception as exc:
        job_manager.delete_job(record.job_id, owner_hash)
        raise HTTPException(status_code=500, detail=f"Failed to inspect APK: {exc}")
    finally:
        await file.close()


@app.post("/api/samples/{sample_type}", response_model=JobResponse)
async def create_sample_job(sample_type: str, request: Request, response: Response):
    if sample_type not in SAMPLE_TYPES:
        raise HTTPException(status_code=404, detail=f"Unknown sample type: {sample_type}")
    token, owner_hash, _ = _get_or_create_session(request, response)
    set_session_cookie(response, token)

    record = job_manager.create_job(owner_hash=owner_hash, filename=f"sample-{sample_type}.apk")
    try:
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, build_sample_apk, sample_type, record.input_apk_path)
        job_manager.inspect_uploaded_job(record)
        return record.to_response()
    except Exception as exc:
        job_manager.delete_job(record.job_id, owner_hash)
        raise HTTPException(status_code=500, detail=f"Failed to build sample APK: {exc}")


@app.get("/api/jobs", response_model=list[JobResponse])
async def list_jobs(request: Request):
    token = extract_session_token(request)
    if not token:
        return []
    return job_manager.list_jobs(hash_session_token(token))


@app.get("/api/jobs/{job_id}", response_model=JobResponse)
async def get_job(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    return record.to_response()


@app.post("/api/jobs/{job_id}/process", response_model=JobResponse)
async def process_job(
    job_id: str,
    request: Request,
    settings_json: str = Form(...),
    keystore_file: UploadFile | None = File(default=None),
):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")

    try:
        raw_settings = json.loads(settings_json)
        settings = ProtectionSettings(**raw_settings)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Invalid protection settings: {exc}")

    if settings.apk_signing and not settings.acknowledge_signing_warning:
        raise HTTPException(
            status_code=400,
            detail="You must acknowledge the APK signing identity warning before proceeding.",
        )

    custom_ks_path: Path | None = None
    if settings.apk_signing and settings.signing_mode == "custom_keystore":
        if keystore_file is None:
            raise HTTPException(
                status_code=400,
                detail="Please upload a keystore file (.jks, .keystore, .p12) for custom keystore signing.",
            )
        if not settings.keystore_alias or not settings.keystore_password:
            raise HTTPException(
                status_code=400,
                detail="Keystore alias and keystore password are required.",
            )
        ks_name = Path(keystore_file.filename or "upload.keystore").name
        custom_ks_path = record.job_dir / f"uploaded_ks_{ks_name}"
        try:
            data = await keystore_file.read()
            if len(data) == 0 or len(data) > 5 * 1024 * 1024:
                raise HTTPException(status_code=400, detail="Invalid keystore file size.")
            custom_ks_path.write_bytes(data)
            custom_ks_path.chmod(0o600)
        finally:
            await keystore_file.close()
    elif keystore_file is not None:
        await keystore_file.close()

    try:
        job_manager.enqueue_processing(record, settings, custom_keystore_path=custom_ks_path)
    except ValueError as exc:
        if custom_ks_path is not None:
            shred_and_remove_file(custom_ks_path)
        raise HTTPException(status_code=409, detail=str(exc))

    return record.to_response()


@app.get("/api/jobs/{job_id}/logs")
async def get_job_logs(job_id: str, request: Request, offset: int = 0):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    logs = record.get_logs(max(0, offset))
    return {"job_id": job_id, "logs": [l.model_dump() for l in logs], "total": record.to_response().log_count}


@app.get("/api/jobs/{job_id}/events")
async def stream_job_events(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")

    async def event_generator():
        last_version = -1
        last_log_idx = 0
        while True:
            if await request.is_disconnected():
                break
            if record.version != last_version:
                last_version = record.version
                resp = record.to_response()
                new_logs = record.get_logs(last_log_idx)
                last_log_idx += len(new_logs)
                payload = {
                    "job": resp.model_dump(),
                    "logs": [l.model_dump() for l in new_logs],
                }
                yield f"event: update\ndata: {json.dumps(payload)}\n\n"
                if resp.status in ("completed", "failed"):
                    yield f"event: done\ndata: {json.dumps({'status': resp.status})}\n\n"
                    break
            else:
                yield ": keepalive\n\n"
            await asyncio.sleep(0.25)

    return StreamingResponse(
        event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/jobs/{job_id}/metadata")
async def get_job_metadata(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.key_metadata is None:
        raise HTTPException(status_code=404, detail="Key metadata is not available for this job yet.")
    return record.key_metadata


@app.get("/api/jobs/{job_id}/download")
async def download_protected_apk(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    resp = record.to_response()
    if not resp.download_ready or record.output_apk_path is None or not record.output_apk_path.is_file():
        raise HTTPException(
            status_code=409,
            detail="Protected APK is not ready or has not passed verification.",
        )
    return FileResponse(
        path=str(record.output_apk_path),
        media_type="application/vnd.android.package-archive",
        filename=record.output_apk_path.name,
        headers={"X-Content-Type-Options": "nosniff"},
    )


@app.post("/api/jobs/{job_id}/restore-manifest")
async def restore_manifest_endpoint(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    try:
        loop = asyncio.get_running_loop()
        report = await loop.run_in_executor(None, job_manager.restore_job_manifest, record)
        return report
    except ValueError as exc:
        raise HTTPException(status_code=409, detail=str(exc))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Manifest restoration failed: {exc}")


@app.get("/api/jobs/{job_id}/download-restored")
async def download_restored_apk(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.restored_apk_path is None or not record.restored_apk_path.is_file():
        raise HTTPException(
            status_code=409,
            detail="Restored APK has not been generated yet. Run manifest restoration first.",
        )
    return FileResponse(
        path=str(record.restored_apk_path),
        media_type="application/vnd.android.package-archive",
        filename=record.restored_apk_path.name,
        headers={"X-Content-Type-Options": "nosniff"},
    )


@app.get("/api/jobs/{job_id}/arsc-preview")
async def get_arsc_preview(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.arsc_preview is None:
        raise HTTPException(status_code=404, detail="ARSC preview is not available for this job.")
    return record.arsc_preview


@app.get("/api/jobs/{job_id}/arsc-report")
async def get_arsc_report(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.arsc_report is None:
        raise HTTPException(status_code=404, detail="ARSC protection report is not available for this job.")
    return record.arsc_report


@app.get("/api/jobs/{job_id}/assets-preview")
async def get_assets_preview(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.assets_preview is None:
        raise HTTPException(status_code=404, detail="Assets preview is not available for this job.")
    return record.assets_preview


@app.get("/api/jobs/{job_id}/assets-report")
async def get_assets_report(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.assets_report is None:
        raise HTTPException(status_code=404, detail="Assets protection report is not available for this job.")
    return record.assets_report


@app.get("/api/jobs/{job_id}/manifest-report")
async def get_manifest_report(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    record = job_manager.get_job(job_id, owner_hash)
    if record is None:
        raise HTTPException(status_code=404, detail="Job not found.")
    if record.manifest_report is None:
        raise HTTPException(status_code=404, detail="Manifest protection report is not available for this job.")
    return record.manifest_report


@app.delete("/api/jobs/{job_id}")
async def delete_job(job_id: str, request: Request):
    owner_hash = _require_owner_hash(request)
    deleted = job_manager.delete_job(job_id, owner_hash)
    if not deleted:
        raise HTTPException(status_code=404, detail="Job not found.")
    return {"deleted": True, "job_id": job_id}


# Mount frontend static assets and SPA index.
if FRONTEND_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(FRONTEND_DIR)), name="static")


@app.get("/")
async def index():
    idx = FRONTEND_DIR / "index.html"
    if not idx.is_file():
        return JSONResponse({"message": "Frontend not built yet."})
    return FileResponse(str(idx))
