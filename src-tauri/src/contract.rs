//! Puerto de shared/contract.ts — tipos del contrato IPC v1.0.0.
//! NO redefinir estos tipos: todos los módulos importan de aquí.
#![allow(non_snake_case)]
// Los variantes de los enums son literales exactos del contrato TS
// (ALTA, MBR, PDF...), no acrónimos de estilo Rust.
#![allow(clippy::upper_case_acronyms)]

use serde::{Deserialize, Serialize};

pub const CONTRACT_VERSION: &str = "1.0.0";

/// Devuelve el literal JSON de un enum del contrato (p. ej. `LEVEL_1_LOGICAL`),
/// para mensajes de progreso/auditoría idénticos a los del servidor TS (que
/// interpola directamente el valor string). Evita `{:?}`, que imprimiría el
/// nombre del variante Rust (`Level1Logical`).
pub fn enum_literal<T: Serialize + ?Sized>(value: &T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

macro_rules! string_enum {
    ($(#[$meta:meta])* $name:ident, [$($v:ident),+ $(,)?]) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
        // Los variantes YA están escritos como literales del contrato
        // (SCREAMING_SNAKE_CASE). No usar `rename_all`: serde los partiría
        // letra a letra (`ALTA` -> `A_L_T_A`).
        #[allow(non_camel_case_types)]
        pub enum $name { $($v),+ }
    };
}

// Nota: los variantes de tipo como 'USB_FLASH' o 'LEVEL_1_LOGICAL' no son
// snake case: se serializan tal cual. Para esos usamos rename explícito.

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceInterfaceType {
    #[serde(rename = "NVME")]
    Nvme,
    #[serde(rename = "SATA_HDD")]
    SataHdd,
    #[serde(rename = "SATA_SSD")]
    SataSsd,
    #[serde(rename = "USB_FLASH")]
    UsbFlash,
    #[serde(rename = "SD_CARD")]
    SdCard,
    #[serde(rename = "RAW_IMAGE")]
    RawImage,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecommendedRoute {
    #[serde(rename = "LEVEL_1_LOGICAL")]
    Level1Logical,
    #[serde(rename = "LEVEL_2_FAST_IMAGE")]
    Level2FastImage,
    #[serde(rename = "LEVEL_3_DEEP_IMAGE")]
    Level3DeepImage,
    #[serde(rename = "LEVEL_5_LAB_REFERRAL")]
    Level5LabReferral,
}

string_enum!(RiskLevel, [NOMINAL, PRECAUCION, CRITICO]);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FilesystemType {
    #[serde(rename = "NTFS")]
    Ntfs,
    #[serde(rename = "FAT32")]
    Fat32,
    #[serde(rename = "EXFAT")]
    Exfat,
    #[serde(rename = "BITLOCKER")]
    Bitlocker,
    #[serde(rename = "RAW")]
    Raw,
    #[serde(rename = "UNKNOWN")]
    Unknown,
}

string_enum!(PartitionScheme, [GPT, MBR, SUPERFLOPPY]);

string_enum!(
    EngineErrorCode,
    [
        READ_ONLY_VIOLATION,
        DEVICE_NOT_FOUND,
        DEVICE_UNSTABLE,
        BITLOCKER_LOCKED,
        CORRUPT_STRUCTURE,
        BOUNDS_EXCEEDED,
        CANCELLED,
        DESTINATION_SAME_AS_SOURCE,
        IO_TIMEOUT,
        PROTOCOL_VERSION_MISMATCH,
        INTERNAL_ERROR,
    ]
);

string_enum!(RecoveryConfidence, [ALTA, MEDIA, BAJA, NULA]);

string_enum!(
    FileCategory,
    [
        DOCUMENTO,
        IMAGEN,
        AUDIO_VIDEO,
        COMPRIMIDO,
        BASE_DATOS,
        SISTEMA,
        OTRO,
    ]
);

string_enum!(SectorRunStatus, [RECOVERED, PENDING, BAD_SECTOR, TRIM_ZERO]);

string_enum!(
    CarvedSignatureType,
    [
        PNG, JPEG, GIF, PDF, ZIP, DOCX, XLSX, PPTX, SQLITE, WAV, AVI, MP4, HEIC, AVIF, MP3, EXE,
        ELF,
    ]
);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SourceKind {
    #[serde(rename = "CLONE_IMAGE")]
    CloneImage,
    #[serde(rename = "SOURCE_READ_ONLY")]
    SourceReadOnly,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageMode {
    #[serde(rename = "LEVEL_2_FAST")]
    Level2Fast,
    #[serde(rename = "LEVEL_3_DEEP")]
    Level3Deep,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExportStatus {
    #[serde(rename = "COMPLETADO")]
    Completado,
    #[serde(rename = "ERROR")]
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditStatus {
    #[serde(rename = "OK")]
    Ok,
    #[serde(rename = "WARN")]
    Warn,
    #[serde(rename = "BLOCKED")]
    Blocked,
    #[serde(rename = "ERROR")]
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum SearchEncoding {
    #[default]
    #[serde(rename = "ASCII")]
    Ascii,
    #[serde(rename = "UTF16LE")]
    Utf16Le,
    #[serde(rename = "HEX")]
    Hex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntropyClassification {
    #[serde(rename = "ZERO_TRIM")]
    ZeroTrim,
    #[serde(rename = "LOW_STRUCTURED")]
    LowStructured,
    #[serde(rename = "BINARY_MEDIA")]
    BinaryMedia,
    #[serde(rename = "ENCRYPTED_COMPRESSED")]
    EncryptedCompressed,
}

string_enum!(
    SessionStatus,
    [
        TRIAJE_COMPLETADO,
        ANALISIS_COMPLETADO,
        IMAGEN_EN_PROGRESO,
        IMAGEN_COMPLETADA,
        CARVING_COMPLETADO,
        CANCELADO,
        DERIVADO_IMAGEN,
        DERIVADO_LAB,
    ]
);

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartAttribute {
    pub id: i64,
    pub name: String,
    pub raw_value: f64,
    pub normalized: i64,
    pub threshold: i64,
    pub status: RiskLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
}

/// Evento de progreso del contrato IPC (shared/contract.ts `EngineProgressEvent`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineProgressEvent {
    pub operation_id: String,
    pub session_id: String,
    pub level: i64,
    pub stage: String,
    pub percent: i64,
    pub bytes_processed: u64,
    pub current_lba: u64,
    pub message: String,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SmartTelemetry {
    pub smart_supported: bool,
    pub temperature_c: Option<i64>,
    pub power_on_hours: Option<i64>,
    pub reallocated_sectors: i64,
    pub pending_sectors: i64,
    pub uncorrectable_sectors: i64,
    pub read_latency_ms_p95: f64,
    pub io_timeouts_observed: i64,
    pub trim_enabled_likely: bool,
    pub mechanical_symptoms: bool,
    pub attributes: Vec<SmartAttribute>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskDevice {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub device_id: String,
    pub display_name: String,
    pub model: String,
    pub serial_number: String,
    pub interface_type: DeviceInterfaceType,
    pub capacity_bytes: u64,
    pub sector_size: u64,
    pub total_sectors: u64,
    pub source_path: String,
    pub is_sample_lab_image: bool,
    pub is_read_only_verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_system_block_device: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mount_point: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub read_only_access_note: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_sha256: Option<String>,
    pub description: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskPartitionInfo {
    pub disk_number: u64,
    pub partition_number: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub drive_letter: Option<String>,
    pub partition_type: String,
    pub size_bytes: u64,
    pub is_system: bool,
    pub is_boot: bool,
    /// Sin letra de unidad (EFI, MSR, recuperación…): se oculta por defecto en
    /// la interfaz salvo que el usuario active «Mostrar objetos ocultos».
    pub is_hidden: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemVolumeInfo {
    pub id: String,
    pub filesystem: String,
    pub mount_point: String,
    pub capacity_bytes: u64,
    pub used_bytes: u64,
    pub available_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_device_path: Option<String>,
    pub raw_readable: bool,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageAdvisory {
    pub code: String,
    pub severity: RiskLevel,
    pub title: String,
    pub explanation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TriageReport {
    pub session_id: String,
    pub device_id: String,
    pub evaluated_at: String,
    pub overall_risk: RiskLevel,
    pub recommended_route: RecommendedRoute,
    /// Código estable para traducir la recomendación en la interfaz. Los
    /// informes guardados antes de existir este campo se leen con `default`.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub recommendation_code: String,
    pub recommendation_headline: String,
    pub recommendation_detail: String,
    pub allow_direct_logical_analysis: bool,
    pub requires_explicit_risk_ack: bool,
    pub bitlocker_detected: bool,
    pub bitlocker_partition_offsets: Vec<u64>,
    pub trim_likely: bool,
    pub mechanical_symptoms: bool,
    pub stability_summary: String,
    pub smart: SmartTelemetry,
    pub advisories: Vec<TriageAdvisory>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VolumeGeometry {
    pub bytes_per_sector: u64,
    pub sectors_per_cluster: u64,
    pub bytes_per_cluster: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_start_lba: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metadata_label: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub partition_index: i64,
    pub scheme: PartitionScheme,
    pub start_lba: u64,
    pub sector_count: u64,
    pub size_bytes: u64,
    pub type_code: String,
    pub type_description: String,
    pub filesystem_type: FilesystemType,
    pub volume_label: String,
    pub is_bootable: bool,
    pub is_encrypted: bool,
    pub parse_warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_geometry: Option<VolumeGeometry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DataRunExtent {
    pub lcn: u64,
    pub cluster_count: u64,
    pub byte_offset: u64,
    pub byte_length: u64,
    /// `true` para un *sparse run* de NTFS: la región lógica no tiene clústeres
    /// asignados y debe reconstruirse como ceros. `byte_offset` y `lcn` no
    /// apuntan a datos reales en ese caso.
    #[serde(default)]
    pub is_sparse: bool,
    /// `true` si el `$DATA` NTFS está comprimido con LZNT1. La extracción debe
    /// agrupar los runs en unidades de compresión (16 clústeres) y
    /// descomprimirlas en lugar de copiar los bytes tal cual.
    #[serde(default)]
    pub is_compressed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveredFileEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub partition_index: i64,
    pub filesystem_type: FilesystemType,
    pub record_id: String,
    pub parent_record_id: String,
    pub name: String,
    pub full_path: String,
    pub is_directory: bool,
    pub is_deleted: bool,
    pub size_bytes: u64,
    // El contrato TS los declara `string | null` (obligatorios): deben emitirse
    // como `null`, no omitirse.
    pub created_utc: Option<String>,
    pub modified_utc: Option<String>,
    pub recovery_confidence: RecoveryConfidence,
    pub confidence_reason: String,
    pub is_resident: bool,
    pub data_runs: Vec<DataRunExtent>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resident_base64: Option<String>,
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<FileCategory>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_signature_mismatch: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct AuditLogEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub session_id: String,
    pub timestamp: String,
    pub level: i64,
    pub operation: String,
    pub target_device: String,
    pub offset_lba: u64,
    pub length_bytes: u64,
    pub status: AuditStatus,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectorHexDump {
    pub lba: u64,
    pub sector_size: u64,
    pub byte_offset: u64,
    pub bytes_read: u64,
    pub hex_lines: Vec<HexLine>,
    pub detected_signatures: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HexLine {
    pub offset_hex: String,
    pub bytes_hex: String,
    pub ascii: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecoveryExportRecord {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub session_id: String,
    pub file_entry_id: i64,
    pub file_name: String,
    pub destination_path: String,
    pub bytes_written: u64,
    pub sha256: String,
    pub status: ExportStatus,
    pub created_at: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SectorMapRun {
    pub start_lba: u64,
    pub sector_count: u64,
    pub status: SectorRunStatus,
    pub attempts: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskImageRecord {
    pub session_id: String,
    pub mode: ImageMode,
    pub source_device_id: String,
    /// Huella del disco original (modelo|serie|capacidad|sector|interfaz).
    /// Impide reanudar un mapa sobre un dispositivo distinto. Los mapas
    /// antiguos no la tienen y se aceptan por compatibilidad.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_fingerprint: Option<String>,
    pub image_path: String,
    pub image_file_name: String,
    pub map_file_name: String,
    pub total_sectors: u64,
    pub sector_size: u64,
    pub block_size_sectors: u64,
    pub recovered_sectors: u64,
    pub pending_sectors: u64,
    pub bad_sectors: u64,
    pub trim_zero_sectors: u64,
    pub passes_completed: Vec<String>,
    pub source_sha256: String,
    pub image_sha256: String,
    pub sha256_match: bool,
    pub duration_ms: u64,
    pub created_at: String,
    pub updated_at: String,
    pub image_download_url: String,
    pub map_download_url: String,
    pub runs: Vec<SectorMapRun>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarvedFileEntry {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<i64>,
    pub session_id: String,
    pub signature_id: CarvedSignatureType,
    pub extension: String,
    pub file_name: String,
    pub start_lba: u64,
    pub byte_offset: u64,
    pub size_bytes: u64,
    pub has_valid_footer: bool,
    pub source_kind: SourceKind,
    pub confidence: RecoveryConfidence,
    pub sha256: String,
    pub header_preview_hex: String,
    pub recovered_path: String,
    pub download_url: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LostPartitionCandidate {
    pub start_lba: u64,
    pub estimated_sectors: u64,
    pub size_bytes: u64,
    pub filesystem_type: FilesystemType,
    pub volume_label: String,
    pub is_backup_boot_sector: bool,
    pub already_mapped: bool,
    pub confidence: RecoveryConfidence,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeepScanResult {
    pub lost_partitions: Vec<LostPartitionCandidate>,
    pub orphan_mft_count: u64,
    pub imported_partitions_count: u64,
    pub imported_files_count: u64,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawSearchMatch {
    pub match_index: u64,
    pub lba: u64,
    pub byte_offset: u64,
    pub encoding: SearchEncoding,
    pub snippet_ascii: String,
    pub snippet_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiskEntropySegment {
    pub segment_index: u64,
    pub start_lba: u64,
    pub end_lba: u64,
    pub shannon_entropy: f64,
    pub zero_ratio: f64,
    pub classification: EntropyClassification,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LabReferralRecord {
    pub session_id: String,
    pub ticket_code: String,
    pub target_lab: String,
    pub operator_note: String,
    pub escalated_at: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionSummary {
    pub id: String,
    pub device_id: String,
    pub device_name: String,
    pub interface_type: DeviceInterfaceType,
    pub capacity_bytes: u64,
    pub created_at: String,
    pub status: SessionStatus,
    pub recommended_route: RecommendedRoute,
    pub current_level: i64,
    pub partitions_found: i64,
    pub files_found: i64,
    pub deleted_files_found: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_recovered_pct: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub carved_files_found: Option<i64>,
}

/// Última verificación completa (origen vs clon) persistida. Se guarda aparte
/// del `DiskImageRecord` porque la huella del imaging es parcial (64 MiB) y
/// esta cubre el archivo/dispositivo completo con SHA-256 estándar.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct IntegrityVerification {
    pub session_id: String,
    pub hash_kind: String,
    pub source_sha256: String,
    pub image_sha256: String,
    pub source_bytes: u64,
    pub image_bytes: u64,
    pub intact: bool,
    pub sizes_match: bool,
    pub image_complete: bool,
    pub source_complete: bool,
    pub resumed: bool,
    pub verified_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SessionDetail {
    pub session: SessionSummary,
    pub device: Option<DiskDevice>,
    pub triage: Option<TriageReport>,
    pub partitions: Vec<PartitionInfo>,
    pub files: Vec<RecoveredFileEntry>,
    pub audit_logs: Vec<AuditLogEntry>,
    pub exports: Vec<RecoveryExportRecord>,
    pub disk_image: Option<DiskImageRecord>,
    pub integrity_verification: Option<IntegrityVerification>,
    pub carved_files: Vec<CarvedFileEntry>,
    pub lab_referral: Option<LabReferralRecord>,
}

/// DTO de error del contrato IPC (distinto del `crate::error::EngineError`
/// interno). Se conserva para paridad 1:1 con `shared/contract.ts`.
#[allow(dead_code)]
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EngineError {
    pub code: EngineErrorCode,
    pub message: String,
    pub recoverable: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn json_of<T: Serialize>(value: &T) -> String {
        serde_json::to_string(value).expect("serializar enum del contrato")
    }

    #[test]
    fn string_enums_serialize_exactly_like_the_ts_contract() {
        assert_eq!(json_of(&RiskLevel::NOMINAL), "\"NOMINAL\"");
        assert_eq!(json_of(&RiskLevel::PRECAUCION), "\"PRECAUCION\"");
        assert_eq!(json_of(&PartitionScheme::SUPERFLOPPY), "\"SUPERFLOPPY\"");
        assert_eq!(
            json_of(&EngineErrorCode::DEVICE_NOT_FOUND),
            "\"DEVICE_NOT_FOUND\""
        );
        assert_eq!(
            json_of(&EngineErrorCode::DESTINATION_SAME_AS_SOURCE),
            "\"DESTINATION_SAME_AS_SOURCE\""
        );
        assert_eq!(json_of(&RecoveryConfidence::ALTA), "\"ALTA\"");
        assert_eq!(json_of(&FileCategory::AUDIO_VIDEO), "\"AUDIO_VIDEO\"");
        assert_eq!(json_of(&FileCategory::BASE_DATOS), "\"BASE_DATOS\"");
        assert_eq!(json_of(&SectorRunStatus::BAD_SECTOR), "\"BAD_SECTOR\"");
        assert_eq!(json_of(&CarvedSignatureType::SQLITE), "\"SQLITE\"");
        assert_eq!(
            json_of(&SessionStatus::TRIAJE_COMPLETADO),
            "\"TRIAJE_COMPLETADO\""
        );
        assert_eq!(
            json_of(&SessionStatus::DERIVADO_IMAGEN),
            "\"DERIVADO_IMAGEN\""
        );
    }

    #[test]
    fn string_enums_roundtrip_from_ts_literals() {
        let confidence: RecoveryConfidence =
            serde_json::from_str("\"MEDIA\"").expect("deserializar MEDIA");
        assert_eq!(confidence, RecoveryConfidence::MEDIA);

        let status: SessionStatus =
            serde_json::from_str("\"ANALISIS_COMPLETADO\"").expect("deserializar estado");
        assert_eq!(status, SessionStatus::ANALISIS_COMPLETADO);

        let category: FileCategory =
            serde_json::from_str("\"DOCUMENTO\"").expect("deserializar categoría");
        assert_eq!(category, FileCategory::DOCUMENTO);
    }

    #[test]
    fn deep_scan_result_serializes_contract_keys() {
        let value = serde_json::to_value(DeepScanResult {
            lost_partitions: Vec::new(),
            orphan_mft_count: 0,
            imported_partitions_count: 0,
            imported_files_count: 0,
            warnings: vec!["aviso".to_string()],
        })
        .expect("serializar DeepScanResult");

        assert!(value.get("lostPartitions").is_some());
        assert!(value.get("warnings").is_some());
        assert!(value.get("lostPartitionCount").is_none());
        assert_eq!(value.get("orphanMftCount"), Some(&serde_json::json!(0)));
    }

    #[test]
    fn enum_literal_returns_contract_strings() {
        assert_eq!(
            enum_literal(&RecommendedRoute::Level3DeepImage),
            "LEVEL_3_DEEP_IMAGE"
        );
        assert_eq!(enum_literal(&FilesystemType::Ntfs), "NTFS");
        assert_eq!(enum_literal(&RiskLevel::CRITICO), "CRITICO");
        assert_eq!(enum_literal(&AuditStatus::Warn), "WARN");
    }

    #[test]
    fn recovered_file_entry_keeps_nullable_timestamps_as_null() {
        let entry: RecoveredFileEntry = serde_json::from_value(serde_json::json!({
            "partitionIndex": 0,
            "filesystemType": "NTFS",
            "recordId": "MFT#42",
            "parentRecordId": "MFT#5",
            "name": "x.txt",
            "fullPath": "/x.txt",
            "isDirectory": false,
            "isDeleted": true,
            "sizeBytes": 3,
            "recoveryConfidence": "ALTA",
            "confidenceReason": "test",
            "isResident": true,
            "dataRuns": [],
            "warnings": []
        }))
        .expect("deserializar RecoveredFileEntry");

        let value = serde_json::to_value(&entry).expect("serializar RecoveredFileEntry");
        assert_eq!(value.get("createdUtc"), Some(&serde_json::Value::Null));
        assert_eq!(value.get("modifiedUtc"), Some(&serde_json::Value::Null));
    }

    #[test]
    fn smart_attribute_uses_camel_case_raw_value() {
        let attr = SmartAttribute {
            id: 5,
            name: "Reallocated_Sector_Ct".to_string(),
            raw_value: 0.0,
            normalized: 100,
            threshold: 10,
            status: RiskLevel::NOMINAL,
            unit: None,
        };
        let value = serde_json::to_value(&attr).expect("serializar SmartAttribute");
        assert_eq!(value.get("rawValue"), Some(&serde_json::json!(0.0)));
        assert!(value.get("raw_value").is_none());
    }
}
