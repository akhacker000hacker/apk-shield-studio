from __future__ import annotations

from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class JobStage(str, Enum):
    UPLOADING = "uploading"
    INSPECTING = "inspecting"
    EXTRACTING = "extracting"
    ENCRYPTING = "encrypting"
    GENERATING_RUNTIME = "generating_runtime"
    REBUILDING = "rebuilding"
    SIGNING = "signing"
    VERIFYING = "verifying"
    COMPLETED = "completed"
    FAILED = "failed"


STAGE_ORDER: list[tuple[JobStage, str, int]] = [
    (JobStage.UPLOADING, "Uploading APK", 10),
    (JobStage.INSPECTING, "Inspecting APK", 22),
    (JobStage.EXTRACTING, "Extracting DEX files", 34),
    (JobStage.ENCRYPTING, "Encrypting DEX payloads", 50),
    (JobStage.GENERATING_RUNTIME, "Generating runtime component", 64),
    (JobStage.REBUILDING, "Rebuilding APK", 76),
    (JobStage.SIGNING, "Signing APK", 86),
    (JobStage.VERIFYING, "Verifying output", 95),
    (JobStage.COMPLETED, "Completed", 100),
]

STAGE_LABELS = {stage: label for stage, label, _ in STAGE_ORDER}
STAGE_PERCENT = {stage: pct for stage, _, pct in STAGE_ORDER}


class DexFileInfo(BaseModel):
    name: str
    index: int
    size: int
    compressed_size: int
    sha256: str
    magic: str
    valid_header: bool


class CompatibilityWarning(BaseModel):
    level: Literal["info", "warning", "error"]
    code: str
    title: str
    detail: str


class ApkInspectionReport(BaseModel):
    filename: str
    file_size: int
    file_sha256: str
    total_zip_entries: int
    has_manifest: bool
    has_resources_arsc: bool
    package_name: str | None = None
    version_name: str | None = None
    version_code: str | None = None
    min_sdk: int | None = None
    target_sdk: int | None = None
    compile_sdk: int | None = None
    application_class: str | None = None
    resolved_application_class: str | None = None
    app_component_factory: str | None = None
    multidex_enabled_flag: bool | None = None
    extract_native_libs: bool | None = None
    is_split_apk: bool = False
    is_already_shielded: bool = False
    total_dex_files: int = 0
    total_dex_size: int = 0
    dex_files: list[DexFileInfo] = Field(default_factory=list)
    native_abis: list[str] = Field(default_factory=list)
    native_library_count: int = 0
    native_libraries: list[str] = Field(default_factory=list)
    asset_count: int = 0
    res_count: int = 0
    signature_entries: list[str] = Field(default_factory=list)
    permissions: list[str] = Field(default_factory=list)
    warnings: list[CompatibilityWarning] = Field(default_factory=list)
    inspection_source: str = "zip+axml"


class ProtectionSettings(BaseModel):
    enable_dex_protection: bool = True
    enable_manifest_protection: bool = False
    enable_arsc_protection: bool = False
    arsc_name_obfuscation: bool = True
    arsc_string_obfuscation: bool = False
    arsc_metadata_obfuscation: bool = False
    arsc_full_safe: bool = False
    enable_assets_protection: bool = False
    assets_unreadable_dirs: bool = True
    assets_randomize_names: bool = True
    assets_encrypt_contents: bool = True
    assets_runtime_decryption: bool = True
    assets_secure_temp_cache: bool = True
    assets_verify_integrity: bool = True
    assets_unicode_dirs: bool = False
    assets_ascii_compat_mode: bool = True
    assets_algorithm: Literal["aes-256-gcm-chunked-v1"] = "aes-256-gcm-chunked-v1"
    algorithm: Literal["aes-256-gcm-chunked-v1"] = "aes-256-gcm-chunked-v1"
    key_length: int = Field(default=32, ge=32, le=32)
    unique_key_per_build: bool = True
    runtime_integrity_verification: bool = True
    apk_signing: bool = True
    signing_mode: Literal["test_keystore", "custom_keystore"] = "test_keystore"
    debug_logging: bool = False
    output_verification: bool = True
    acknowledge_signing_warning: bool = False
    keystore_alias: str | None = None
    keystore_password: str | None = None
    key_password: str | None = None


class VerificationCheck(BaseModel):
    name: str
    status: Literal["pass", "warning", "fail", "not_performed"]
    detail: str


class VerificationReport(BaseModel):
    verified: bool
    output_filename: str | None = None
    output_size: int | None = None
    output_sha256: str | None = None
    signature_schemes: list[str] = Field(default_factory=list)
    signer_sha256: str | None = None
    signer_subject: str | None = None
    signing_mode_used: str | None = None
    checks: list[VerificationCheck] = Field(default_factory=list)


class ProtectionEntryMetadata(BaseModel):
    """Sanitized file-mapping entry (never contains raw encryption keys)."""

    original_filename: str
    protected_filename: str
    original_size: int
    protected_size: int
    algorithm: str
    key_id: str
    integrity_hash: str
    encrypted_sha256: str
    payload_type: Literal["dex", "manifest_axml", "xml", "binary"]
    order_index: int
    restoration_method: Literal["runtime_classloader", "pre_install_rebuild", "none"]
    chunk_size: int


class KeyMetadataSummary(BaseModel):
    algorithm: str
    security_classification: str
    security_notice: str
    key_length: int
    key_id: str | None = None
    key_sha256: str | None = None
    dex_key_id: str | None = None
    manifest_key_id: str | None = None
    unique_per_build: bool
    dex_protected: bool = False
    manifest_protected: bool = False
    payload_count: int
    chunk_size: int
    restoration_mode: str = "none"
    manifest_compatibility_note: str | None = None
    entries: list[ProtectionEntryMetadata] = Field(default_factory=list)
    created_at: str


class ManifestRestorationReport(BaseModel):
    restored: bool
    output_filename: str
    output_size: int
    output_sha256: str
    restored_manifest_sha256: str
    restored_manifest_size: int
    package_name: str | None = None
    application_class: str | None = None
    key_id: str
    download_url: str | None = None


class LogEntry(BaseModel):
    timestamp: str
    level: Literal["DEBUG", "INFO", "WARN", "ERROR"]
    stage: str
    message: str


class JobResponse(BaseModel):
    job_id: str
    status: Literal["inspected", "queued", "processing", "completed", "failed"]
    stage: JobStage
    stage_label: str
    progress_percent: int
    created_at: str
    updated_at: str
    expires_at: str
    original_filename: str
    error_message: str | None = None
    inspection: ApkInspectionReport | None = None
    settings: dict[str, Any] | None = None
    key_metadata: KeyMetadataSummary | None = None
    verification: VerificationReport | None = None
    manifest_restoration: ManifestRestorationReport | None = None
    arsc_preview: dict[str, Any] | None = None
    arsc_report: dict[str, Any] | None = None
    assets_preview: dict[str, Any] | None = None
    assets_report: dict[str, Any] | None = None
    manifest_report: dict[str, Any] | None = None
    download_ready: bool = False
    download_url: str | None = None
    manifest_restore_ready: bool = False
    log_count: int = 0
