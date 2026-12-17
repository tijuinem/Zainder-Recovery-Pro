# SPEC — Zainder Recovery Pro (Tauri nativo, backend Rust)

Reescritura del backend Node/TypeScript (server/, shared/) en Rust, dentro de un app **Tauri 2**.
El frontend React (`dist/`, compilado con Vite) **NO se modifica**: el binario Rust lo sirve embebido y expone la misma API HTTP `/api/...`. La ventana Tauri carga `http://127.0.0.1:<puerto>/`.

## Fuente de verdad
Cada módulo Rust es un puerto directo del archivo TypeScript correspondiente. **Lee primero el TS y replica su comportamiento línea a lógica**: mismos nombres de endpoint, mismos nombres de campos JSON (camelCase), mismos textos (esp/MENSAJES), mismos códigos de error, mismas tablas SQLite. Si el TS imprime un texto en español, el Rust debe imprimir exactamente el mismo.

## Estructura del crate (src-tauri/)

| Archivo | Puerto de | Status |
|---|---|---|
| `src/main.rs` | servidor.ts + bootstrap ventana Tauri | hecho (main repo) |
| `src/contract.rs` | shared/contract.ts (tipos + CONTRACT_VERSION) | hecho (main repo) |
| `src/error.rs` | ReadOnlyEngineError + códigos | hecho (main repo) |
| `src/util.rs` | rutas de datos, timestamps, dirs | hecho (main repo) |
| `src/progress.rs` | hub de eventos de progreso (SSE) | hecho (main repo) |
| `src/read_only.rs` | server/engine/readOnlyDevice.ts | agente |
| `src/system_drives.rs` | server/engine/systemDrives.ts | agente |
| `src/triage.rs` | server/engine/triage.ts | agente |
| `src/db.rs` | server/db.ts (rusqlite bundled) | agente |
| `src/parsers/partitions.rs` | server/engine/parsers/partitionParser.ts | agente |
| `src/parsers/cluster.rs` | server/engine/parsers/clusterCollision.ts | agente |
| `src/parsers/ntfs.rs` | server/engine/parsers/ntfsParser.ts | agente |
| `src/parsers/fat.rs` | server/engine/parsers/fat32ExfatParser.ts | agente |
| `src/parsers/deep.rs` | server/engine/parsers/deepRecovery.ts | agente |
| `src/imaging.rs` | server/engine/imagingAndCarving.ts | agente |
| `src/zip_builder.rs` | server/engine/zipBuilder.ts | agente |
| `src/test_image.rs` | server/engine/testImageGenerator.ts | agente |
| `src/forensic_tools.rs` | server/engine/forensicTools.ts | agente |
| `src/engine_core.rs` | server/engine/engineCore.ts (+ workerProcess.ts: mismo dispatch in-proceso) | fase 2 |
| `src/api.rs` | server/routes.ts (axum: JSON, multipart, SSE) | fase 2 |

## Convenciones obligatorias

1. **Tipos**: usa `crate::contract::*` tal cual (serde con `rename_all = "camelCase"` ya definido). NO redefinas tipos del contrato. Si te falta un tipo auxiliar (p. ej. estructuras internas de parseo), defínelo en tu módulo con `#[derive(Serialize, Deserialize, Clone, Debug)]` y camelCase.
2. **Errores**: usa `crate::error::EngineError { code: EngineErrorCode, message, recoverable, details }`, `From<std::io::Error>`, `From<rusqlite::Error>` ya definidos. Las operaciones devuelven `Result<T, EngineError>`; equivaldio a `ReadOnlyEngineError` → error con el mismo `code`.
3. **Lectura solo-lectura**: todo acceso a origen (`\\.\PhysicalDriveN` o imagen `.img`) es exclusivamente `OpenOptions::new().read(true).open(...)`. Prohibido cualquier write al origen. Idéntico a ADR-003.
4. **Timestamps**: `util::utc_now_iso()` (mismo formato ISO-8601 que `new Date().toISOString()`, milisegundos).
5. **Rutas de datos**: SIEMPRE vía `util::data_dir()` y sus variantes (`uploads_dir()`, `recovered_dir()`, `images_dir()`, `carved_dir()`, `samples_dir()`). Nunca `current_dir()`.
6. **Progreso**: las operaciones largas reciben un callback `&dyn Fn(EngineProgressEvent)` idéntico al `emitProgress` del worker TypeScript (mismos stages/porcentajes/campos).
7. **Números**: LBA/offsets en `u64`; tamaños de campo int del contrato según el TS. `id?: number` → `Option<i64>`.
8. **Estado global**: los módulos se comunican vía parámetros y `crate::AppState` (ver main.rs): contiene Arc de ProgressHub y nada más; la conexión SQLite se abre por llamada (getDb) igual que en TS.
9. **Estilo**: Rust idiomático pero fiel; usa `std::fs` + `std::io::Seek`, shannon entropy manual, sin dependencias extra no aprobadas. `serde_json::Value` para payloads dinámicos.
10. Compila tu módulo mentalmente con los tipos del contrato proporcionados; los warnings de muerte de código son aceptables, errores no.

## Dependencias disponibles en Cargo.toml (no añadir otras)
tauri 2, axum 0.8 (features multipart), tokio (full), tokio-stream(sync), serde/serde_json, rusqlite (bundled), sha2, hex, zip 2 (deflate-flate2, wtr writing), uuid v4, chrono(serde), include_dir, parking_lot, thiserror 2, windows-sys (Win32_Storage_FileSystem, Win32_Foundation, Win32_System_IO), glob.

## Entregable de cada agente
El archivo .rs indicado + un listado final de las funciones `pub` que exporta (nombre + firma) para el integrador.

## API inter-módulos (FIRMA OBLIGATORIA — código contra estas, aunque el archivo esté stub)
Nombres = snake_case del export TS; mismos parámetros en el mismo orden (adaptando tipos Rust).

```rust
// --- read_only.rs (agent: device-layer) ---
pub struct ReadOnlyBlockDevice; // campos pub: file_path: String, size_bytes: u64, sector_size: u64, total_sectors: u64
impl ReadOnlyBlockDevice {
    // Opciones TS {sectorSize?, knownSizeBytes?, sessionId, targetLabel, auditSink?} → struct:
    pub fn open(file_path: &str, opts: &OpenOptions) -> EngineResult<Self>;
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> EngineResult<usize>;
    pub fn read_sectors(&mut self, start_lba: u64, sector_count: u32) -> EngineResult<Vec<u8>>;
    // + periódicamente vuelca/appenda el auditSink como en TS (misma semántica).
}
pub struct OpenOptions { pub sector_size: Option<u64>, pub known_size_bytes: Option<u64>,
    pub session_id: String, pub target_label: String, pub audit_sink_to_db: bool }
pub fn compute_file_sha256(file_path: &str) -> EngineResult<String>;
pub fn ensure_path_inside_base(base_dir: &str, candidate_path: &str) -> EngineResult<String>;

// --- system_drives.rs (agent: devices-triage) ---
pub fn enumerate_system_hardware_drives() -> Vec<DiskDevice>;

// --- triage.rs (agent: devices-triage) ---
pub struct SimulatedBadZone {...} // como en TS
pub struct DeviceHardwareProfile {...} // como en TS
pub fn evaluate_level0_triage(/* mismos params que evaluateLevel0Triage */) -> EngineResult<TriageReport>;

// --- forensic_tools.rs (agent: devices-triage) ---
pub fn classify_file_category(file_name: &str, is_directory: bool) -> FileCategory;
pub fn detect_header_signature_label(header: &[u8]) -> Option<String>;
pub fn enrich_files_with_forensic_metadata(...) // como en TS
pub fn search_raw_disk_operation(...)  // como en TS (público, lo llama engine_core)
pub fn compute_disk_entropy_operation(...) // como en TS

// --- parsers/partitions.rs (agent: parser-partitions) ---
pub fn probe_filesystem_signature(...) -> EngineResult<Option<...>>; // como TS
pub fn parse_partitions(device: &mut crate::read_only::ReadOnlyBlockDevice) -> EngineResult<PartitionParseResult>;
// PartitionParseResult = struct { partitions: Vec<PartitionInfo>, warnings: Vec<String> } (ver TS)

// --- parsers/cluster.rs (agent: parser-partitions) ---
pub fn annotate_cluster_collisions(files: &mut [RecoveredFileEntry]) -> /* como TS */;

// --- parsers/ntfs.rs (agent: parser-ntfs) ---
pub fn parse_ntfs_partition(...) -> EngineResult<Vec<RecoveredFileEntry>>;
pub fn extract_ntfs_file_content(...) -> EngineResult<...>; // como TS

// --- parsers/fat.rs (agent: parser-fat) ---
pub fn parse_fat32_partition(...) -> EngineResult<Vec<RecoveredFileEntry>>;
pub fn parse_exfat_partition(...) -> EngineResult<Vec<RecoveredFileEntry>>;
pub fn extract_cluster_runs_content(...) -> EngineResult<...>; // como TS

// --- parsers/deep.rs (agent: parser-deep) ---
pub fn scan_lost_partitions(...) -> EngineResult<Vec<LostPartitionCandidate>>;
pub fn scan_raw_mft_orphans(...) -> EngineResult<...>; // como TS
pub fn perform_deep_partition_and_mft_scan(...) -> EngineResult<DeepScanResult>;

// --- db.rs (agent: db-sqlite) ---
pub fn get_db(custom_path: Option<&str>) -> EngineResult<rusqlite::Connection>;
// + snake_case de cada export de db.ts: create_session_record, update_session_status,
//   save_triage_report, replace_session_analysis, append_audit_logs, insert_recovery_export,
//   save_disk_image_record, replace_carved_files, save_lab_referral, list_sessions,
//   get_session_detail, get_file_entry_by_id, delete_session_record.
// Misma tabla/columnas/SQL que en TS (traduciendo ?→?1 placeholders si hace falta).

// --- imaging.rs (agent: imaging-carving) ---
pub fn acquire_fast_image_operation(...) -> EngineResult<DiskImageRecord>;
pub fn deep_retry_image_operation(...) -> EngineResult<DiskImageRecord>;
pub fn carve_unallocated_space_operation(...) -> EngineResult<Vec<CarvedFileEntry>>;
pub fn extract_carved_bundle_to_zip(...) -> EngineResult<...>; // como TS
// Las 3 operaciones largas reciben on_progress: &dyn Fn(EngineProgressEvent) (SPEC regla 6).

// --- zip_builder.rs (agent: imaging-carving) ---
pub struct ZipInputEntry { /* como en TS */ }
pub fn build_zip_archive(entries: &[ZipInputEntry]) -> EngineResult<Vec<u8>>;

// --- test_image.rs (agent: imaging-carving) ---
pub const LAB_SAMPLES: &[LabSampleSpec] = &[/* idénticos al TS */];
pub struct LabSampleSpec { /* como en TS */ }
pub fn list_existing_lab_sample_images(samples_dir: &std::path::Path) -> Vec<DiskDevice>;
pub fn ensure_lab_sample_images(samples_dir: &std::path::Path) -> Vec<DiskDevice>;

// --- engine_core.rs (FASE 2) ---
// snake_case de las 15 runX/enumerate de engineCore.ts. Firma tipo:
pub fn run_logical_analysis_operation(
    session_id: &str, device_id: &str, trim_likely: bool,
    on_progress: &dyn Fn(crate::contract::EngineProgressEvent),
) -> EngineResult<serde_json::Value>;
```
