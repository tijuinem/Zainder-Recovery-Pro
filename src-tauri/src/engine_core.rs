//! Núcleo del motor: enumeración de dispositivos y las 16 operaciones.
//! Port 1:1 de server/engine/engineCore.ts
//! Cada operación devuelve EngineResult<Value> con las claves exactas del contrato TS.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::contract::SearchEncoding;
use crate::contract::*;
use crate::error::{EngineError, EngineResult};
use crate::forensic_tools::{
    compute_disk_entropy_operation, enrich_files_with_forensic_metadata, search_raw_disk_operation,
};
use crate::imaging::{
    acquire_fast_image_operation, carve_unallocated_space_operation, deep_retry_image_operation,
    ImageOperationResult,
};
use crate::parsers::cluster::annotate_cluster_collisions;
use crate::parsers::deep::perform_deep_partition_and_mft_scan;
use crate::parsers::fat::{
    parse_exfat_partition, parse_fat32_partition, stream_cluster_runs_content,
};
use crate::parsers::ntfs::{parse_ntfs_partition, stream_ntfs_file_content};
use crate::parsers::partitions::{parse_partitions, PartitionParseResult};
use crate::read_only::{
    compute_baseline_sha256, ensure_path_inside_base, OpenOptions, ReadOnlyBlockDevice,
    BASELINE_HASH_LIMIT,
};
use crate::system_drives::enumerate_system_hardware_drives_full;
use crate::test_image::{ensure_lab_sample_images, list_existing_lab_sample_images};
use crate::triage::{evaluate_level0_triage, DeviceHardwareProfile};
use crate::util::{data_dir, samples_dir, utc_now_iso};
use crate::zip_builder::{dedupe_name, safe_zip_entry_name, ZipStreamWriter};

// ---------------------------------------------------------------------------
// Rutas de datos
// ---------------------------------------------------------------------------

/// Equivalente a `path.resolve(p)`: absolutiza y normaliza sin exigir que el
/// destino exista (a diferencia de `canonicalize`).
fn resolve_path(p: &str) -> PathBuf {
    std::path::absolute(p).unwrap_or_else(|_| PathBuf::from(p))
}

/// Trunca de forma segura (sin panic) para mensajes de hash.
fn truncate_chars(s: &str, n: usize) -> String {
    s.chars().take(n).collect()
}
fn uploads_dir() -> PathBuf {
    data_dir().join("uploads")
}
fn recovered_dir() -> PathBuf {
    data_dir().join("recovered")
}

pub(crate) fn smart_telemetry_default() -> SmartTelemetry {
    SmartTelemetry {
        smart_supported: false,
        temperature_c: None,
        power_on_hours: None,
        reallocated_sectors: 0,
        pending_sectors: 0,
        uncorrectable_sectors: 0,
        read_latency_ms_p95: 8.0,
        io_timeouts_observed: 0,
        trim_enabled_likely: false,
        mechanical_symptoms: false,
        attributes: Vec::new(),
    }
}

// ---------------------------------------------------------------------------
// Resolve device for operation (internal helper)
// ---------------------------------------------------------------------------

pub(crate) struct ResolvedDevice {
    pub device: DiskDevice,
    pub profile: Option<DeviceHardwareProfile>,
}

pub(crate) fn resolve_device_for_operation(device_id: &str) -> EngineResult<ResolvedDevice> {
    let sys = enumerate_devices_with_scope("system")?;
    if let Some(dev_val) = sys["devices"].as_array().and_then(|a| {
        a.iter()
            .find(|d| d["deviceId"].as_str() == Some(device_id))
            .cloned()
    }) {
        if let Ok(device) = serde_json::from_value::<DiskDevice>(dev_val) {
            let profile =
                serde_json::from_value::<DeviceHardwareProfile>(sys["profiles"][device_id].clone())
                    .ok();
            return Ok(ResolvedDevice { device, profile });
        }
    }

    let existing = list_existing_lab_sample_images(&samples_dir());
    if let Some(device) = existing.into_iter().find(|d| d.device_id == device_id) {
        let meta_path = PathBuf::from(format!("{}.meta.json", device.source_path));
        let profile = if meta_path.exists() {
            fs::read_to_string(&meta_path)
                .ok()
                .and_then(|s| serde_json::from_str::<DeviceHardwareProfile>(&s).ok())
        } else {
            None
        };
        return Ok(ResolvedDevice { device, profile });
    }

    let all = enumerate_devices_with_scope("all")?;
    if let Some(dev_val) = all["devices"].as_array().and_then(|a| {
        a.iter()
            .find(|d| d["deviceId"].as_str() == Some(device_id))
            .cloned()
    }) {
        if let Ok(device) = serde_json::from_value::<DiskDevice>(dev_val) {
            let profile =
                serde_json::from_value::<DeviceHardwareProfile>(all["profiles"][device_id].clone())
                    .ok();
            return Ok(ResolvedDevice { device, profile });
        }
    }

    Err(EngineError::new(
        EngineErrorCode::DEVICE_NOT_FOUND,
        format!("No se encontró el dispositivo {}.", device_id),
        false,
    ))
}

fn open_block_device(device: &DiskDevice, session_id: &str) -> EngineResult<ReadOnlyBlockDevice> {
    ReadOnlyBlockDevice::open(
        &device.source_path,
        &OpenOptions {
            sector_size: Some(device.sector_size),
            known_size_bytes: Some(device.capacity_bytes),
            session_id: session_id.to_string(),
            target_label: device.display_name.clone(),
            audit_sink_to_db: true,
        },
    )
}

// ---------------------------------------------------------------------------
// Helper: Emit progress event
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)] // campos del evento de progreso del contrato
fn emit_progress(
    op_id: &str,
    session_id: &str,
    level: i64,
    stage: &str,
    percent: i64,
    bytes: i64,
    lba: i64,
    message: &str,
) -> Value {
    json!({
        "operationId": op_id,
        "sessionId": session_id,
        "level": level,
        "stage": stage,
        "percent": percent,
        "bytesProcessed": bytes,
        "currentLba": lba,
        "message": message,
        "timestamp": utc_now_iso(),
    })
}

// ---------------------------------------------------------------------------
// enumerateDevicesWithScope
// ---------------------------------------------------------------------------

/// Igual que `upload-${entry.replace(/[^a-zA-Z0-9_-]/g, '_')}` del TS: el
/// punto NO se conserva en el `deviceId` (sólo en el nombre del archivo).
fn uploaded_device_id(file_name: &str) -> String {
    let safe_id: String = file_name
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    format!("upload-{safe_id}")
}

/// Equivalente aproximado de `IMG-${stat.ino}` del TS. El índice de archivo
/// (`file_index`) de `std::os::windows::fs::MetadataExt` sigue siendo inestable
/// en Rust 1.80, así que se usa el tamaño como identificador estable y barato.
fn upload_serial_number(_meta: &fs::Metadata, size: u64) -> String {
    format!("IMG-{size}")
}

pub fn enumerate_devices_with_scope(scope: &str) -> EngineResult<Value> {
    let enumeration = enumerate_system_hardware_drives_full();

    let lab_devices: Vec<DiskDevice> = if scope == "system" {
        Vec::new()
    } else {
        ensure_lab_sample_images(&samples_dir())
    };

    let mut profiles: HashMap<String, Value> = HashMap::new();

    for dev in &enumeration.accessible_block_devices {
        profiles.insert(
            dev.device_id.clone(),
            json!({
                "model": dev.model,
                "serialNumber": dev.serial_number,
                "interfaceType": dev.interface_type,
                "smart": smart_telemetry_default(),
                "description": dev.description,
            }),
        );
    }

    for dev in &lab_devices {
        let meta_path = PathBuf::from(format!("{}.meta.json", dev.source_path));
        if let Ok(meta_raw) = fs::read_to_string(&meta_path) {
            if let Ok(meta) = serde_json::from_str::<Value>(&meta_raw) {
                profiles.insert(dev.device_id.clone(), meta);
            }
        }
    }

    let _ = fs::create_dir_all(uploads_dir());
    let mut uploaded_devices: Vec<DiskDevice> = Vec::new();

    if let Ok(entries) = fs::read_dir(uploads_dir()) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            let lower = name.to_ascii_lowercase();
            if !(lower.ends_with(".img")
                || lower.ends_with(".dd")
                || lower.ends_with(".raw")
                || lower.ends_with(".vhd"))
            {
                continue;
            }
            let full_path = match ensure_path_inside_base(
                &uploads_dir().to_string_lossy(),
                &path.to_string_lossy(),
            ) {
                Ok(p) => p,
                Err(_) => continue,
            };
            let Ok(meta) = fs::metadata(&full_path) else {
                continue;
            };
            if !meta.is_file() {
                continue;
            }
            let size = meta.len();
            let device_id = uploaded_device_id(name);
            let serial_number = upload_serial_number(&meta, size);
            uploaded_devices.push(DiskDevice {
                id: None,
                device_id: device_id.clone(),
                display_name: format!("{name} (Imagen subida)"),
                model: format!("Archivo de Imagen RAW ({name})"),
                serial_number: serial_number.clone(),
                interface_type: DeviceInterfaceType::RawImage,
                capacity_bytes: size,
                sector_size: 512,
                total_sectors: size / 512,
                source_path: full_path,
                is_sample_lab_image: false,
                is_read_only_verified: true,
                is_system_block_device: None,
                mount_point: None,
                read_only_access_note: None,
                source_sha256: None,
                description: "Imagen binaria cargada por el usuario y abierta en modo estricto de solo lectura.".to_string(),
            });
            profiles.insert(
                device_id,
                json!({
                    "model": format!("Archivo de Imagen RAW ({name})"),
                    "serialNumber": serial_number,
                    "interfaceType": "RAW_IMAGE",
                    "smart": smart_telemetry_default(),
                    "description": "Imagen de disco sin telemetría SMART directa.",
                }),
            );
        }
    }

    let all_devices: Vec<&DiskDevice> = enumeration
        .accessible_block_devices
        .iter()
        .chain(uploaded_devices.iter())
        .chain(lab_devices.iter())
        .collect();

    let devices: Vec<Value> = all_devices
        .iter()
        .map(|d| {
            let mut value = serde_json::to_value(*d).unwrap_or(Value::Null);
            // El rol viaja junto al dispositivo para que la UI agrupe y ordene
            // (sistema operativo → datos → externos) sin heurísticas frágiles.
            let role = enumeration
                .disk_roles
                .get(&d.device_id)
                .cloned()
                .unwrap_or_else(|| {
                    if d.is_sample_lab_image {
                        "sample".to_string()
                    } else if matches!(d.interface_type, DeviceInterfaceType::RawImage) {
                        "image".to_string()
                    } else if matches!(
                        d.interface_type,
                        DeviceInterfaceType::UsbFlash | DeviceInterfaceType::SdCard
                    ) {
                        "external".to_string()
                    } else {
                        "data".to_string()
                    }
                });
            if let Value::Object(map) = &mut value {
                map.insert("deviceRole".to_string(), Value::String(role));
            }
            value
        })
        .collect();

    Ok(json!({
        "devices": devices,
        "systemVolumes": serde_json::to_value(&enumeration.system_volumes).unwrap_or(Value::Null),
        "partitions": serde_json::to_value(&enumeration.partitions).unwrap_or(Value::Array(vec![])),
        "profiles": serde_json::to_value(&profiles).unwrap_or(Value::Null),
    }))
}

/// Firma del SPEC (`enumerateDevices()`): listado completo sin scope.
#[allow(dead_code)]
pub fn enumerate_devices() -> EngineResult<Value> {
    enumerate_devices_with_scope("all")
}

// ---------------------------------------------------------------------------
// runTriageOperation
// ---------------------------------------------------------------------------

/// ¿Hay que consultar la telemetría física del origen?
///
/// Las muestras de laboratorio llevan SMART simulado; los archivos de imagen no
/// exponen SMART. Solo los dispositivos de bloque reales (Windows
/// `\\.\PhysicalDriveN` / `\\.\X:`, Unix `/dev/...`) tienen sentido aquí.
fn should_query_hardware_smart(is_raw_device: bool, is_sample_lab_image: bool) -> bool {
    is_raw_device && !is_sample_lab_image
}

/// ¿Se puede calcular la huella base sin exponer más la unidad?
///
/// En una derivación a laboratorio (síntomas mecánicos o ruta Nivel 5) el
/// informe ya recomienda dejar de leer. Hashear hasta 64 MiB añadiría lecturas
/// que pueden agravar el daño, así que se omite y la imagen (si el usuario la
/// pidiera más adelante) calculará su propia huella.
fn should_hash_baseline(mechanical_symptoms: bool, route: RecommendedRoute) -> bool {
    !mechanical_symptoms && route != RecommendedRoute::Level5LabReferral
}

pub fn run_triage_operation(
    session_id: &str,
    device_id: &str,
    on_progress: &dyn Fn(Value),
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let mut device = resolved.device;
    let profile = resolved.profile;

    let mut block_device = open_block_device(&device, session_id)?;

    // Los perfiles de laboratorio conservan su SMART simulado. Para hardware
    // real se consulta el dispositivo (ATA SMART / NVMe Health Log / TRIM) y,
    // si no hay datos, se deja smart_supported=false para que el triaje diga
    // "salud desconocida" en lugar de inventar un estado nominal.
    //
    // Ojo: `profile` también existe para los discos reales (solo aporta
    // descripción y un SMART por defecto), así que no sirve como discriminante.
    // La fuente de verdad es si el origen es un dispositivo de bloque real.
    let is_raw_device =
        device.source_path.starts_with(r"\\.\") || device.source_path.starts_with("/dev/");
    let should_query_smart = should_query_hardware_smart(is_raw_device, device.is_sample_lab_image);
    let mut smart = profile
        .as_ref()
        .map(|p| p.smart.clone())
        .unwrap_or_else(smart_telemetry_default);
    let mut smart_from_tool = false;
    if should_query_smart {
        if let Some(real) =
            crate::health::query_device_health(&device.source_path, &device.interface_type)
        {
            smart = real;
        } else if let Some(from_tool) = crate::health::query_smartctl(&device.source_path) {
            // Respaldo solo si la instalación del usuario trae smartmontools;
            // nunca se empaqueta ni se descarga. Si tampoco hay datos, se
            // mantiene smart_supported=false.
            smart = from_tool;
            smart_from_tool = true;
        }
        let (latency_ms, timeouts) = crate::health::measure_read_latency(&mut block_device, 6);
        smart.read_latency_ms_p95 = latency_ms;
        smart.io_timeouts_observed = timeouts;
    }

    on_progress(emit_progress(
        &format!("triage-{}", session_id),
        session_id,
        0,
        "SMART_TELEMETRY",
        35,
        0,
        0,
        "Consultando estabilidad SMART y geometría del dispositivo...",
    ));

    on_progress(emit_progress(
        &format!("triage-{}", session_id),
        session_id,
        0,
        "HEADER_PROBE",
        75,
        4096,
        0,
        "Verificando firmas MBR/GPT y detección temprana de BitLocker (-FVE-FS-)...",
    ));

    let mut report = evaluate_level0_triage(session_id, &device, &mut block_device, &smart)?;
    if smart_from_tool
        && !report
            .advisories
            .iter()
            .any(|a| a.code == "SMART_SOURCE_SMARTCTL")
    {
        report.advisories.push(TriageAdvisory {
            code: "SMART_SOURCE_SMARTCTL".to_string(),
            severity: RiskLevel::NOMINAL,
            title: "Telemetría SMART obtenida mediante smartctl".to_string(),
            explanation: "Los IOCTL nativos no expusieron salud SMART, así que se usó la instalación de smartmontools del sistema en modo de solo lectura. Los valores mostrados provienen del JSON de smartctl, no de una lectura directa del controlador por esta aplicación.".to_string(),
        });
    }

    // Huella base SHA-256. Se omite cuando el propio triaje ha pedido parar:
    // hashear 64 MiB de una unidad con síntomas mecánicos añadiría lecturas
    // peligrosas justo después de recomendar el Nivel 5. La imagen, si se
    // solicitara, calcula su propia huella cuando sea seguro.
    if should_hash_baseline(report.mechanical_symptoms, report.recommended_route) {
        device.source_sha256 = Some(compute_baseline_sha256(
            &device.source_path,
            device.capacity_bytes,
        )?);
        let baseline_detail = if device.capacity_bytes > BASELINE_HASH_LIMIT {
            format!(
                "Huella base de solo lectura (primeros {} MiB) registrada: SHA-256 {}...",
                BASELINE_HASH_LIMIT / (1024 * 1024),
                device
                    .source_sha256
                    .as_ref()
                    .map(|s| &s[0..16])
                    .unwrap_or("")
            )
        } else {
            format!(
                "Huella base de solo lectura registrada: SHA-256 {}...",
                device
                    .source_sha256
                    .as_ref()
                    .map(|s| &s[0..16])
                    .unwrap_or("")
            )
        };
        block_device.record_audit(
            0,
            "HASH_BASELINE_SHA256",
            0,
            device.capacity_bytes.min(BASELINE_HASH_LIMIT),
            AuditStatus::Ok,
            &baseline_detail,
        );
    } else {
        device.source_sha256 = None;
        block_device.record_audit(
            0,
            "HASH_BASELINE_SKIPPED",
            0,
            0,
            AuditStatus::Warn,
            "Huella base omitida: la unidad presenta síntomas críticos o derivación a laboratorio. No se añaden lecturas sobre el origen; la imagen, si se realiza, calculará su propia huella.",
        );
    }

    on_progress(emit_progress(
        &format!("triage-{}", session_id),
        session_id,
        0,
        "TRIAGE_DONE",
        100,
        4096,
        0,
        &format!(
            "Triaje completado: ruta recomendada {}.",
            enum_literal(&report.recommended_route)
        ),
    ));

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "device": device,
        "report": report,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// runLogicalAnalysisOperation
// ---------------------------------------------------------------------------

pub fn run_logical_analysis_operation(
    session_id: &str,
    device_id: &str,
    trim_likely: bool,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(Value),
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let mut block_device = open_block_device(&device, session_id)?;

    if is_cancelled.map(|f| f()).unwrap_or(false) {
        return Err(EngineError::new(
            EngineErrorCode::CANCELLED,
            "Operación cancelada por el usuario.",
            false,
        ));
    }

    on_progress(emit_progress(
        &format!("analyze-{}", session_id),
        session_id,
        1,
        "PARTITION_SCAN",
        20,
        512,
        0,
        "Analizando tabla de particiones MBR/EBR/GPT en modo solo lectura...",
    ));

    let PartitionParseResult {
        partitions,
        warnings: part_warnings,
    } = parse_partitions(&mut block_device)?;
    let mut all_files: Vec<RecoveredFileEntry> = Vec::new();
    let mut all_warnings = part_warnings;

    let total_parts = std::cmp::max(1, partitions.len());
    for (i, part) in partitions.iter().enumerate() {
        if is_cancelled.map(|f| f()).unwrap_or(false) {
            return Err(EngineError::new(
                EngineErrorCode::CANCELLED,
                "Análisis lógico cancelado por el usuario.",
                false,
            ));
        }

        on_progress(emit_progress(
            &format!("analyze-{}", session_id),
            session_id,
            1,
            "FILESYSTEM_SCAN",
            30 + (((i as f64 + 0.5) / total_parts as f64) * 65.0).round() as i64,
            (part.start_lba + 1) as i64 * device.sector_size as i64,
            part.start_lba as i64,
            &format!(
                "Analizando partición #{} ({}) en LBA {}...",
                part.partition_index,
                enum_literal(&part.filesystem_type),
                part.start_lba
            ),
        ));

        match part.filesystem_type {
            FilesystemType::Ntfs => {
                let res = parse_ntfs_partition(&mut block_device, part, trim_likely)?;
                all_files.extend(res.files);
                all_warnings.extend(res.warnings);
            }
            FilesystemType::Fat32 => {
                let res = parse_fat32_partition(&mut block_device, part, trim_likely)?;
                all_files.extend(res.files);
                all_warnings.extend(res.warnings);
            }
            FilesystemType::Exfat => {
                let res = parse_exfat_partition(&mut block_device, part, trim_likely)?;
                all_files.extend(res.files);
                all_warnings.extend(res.warnings);
            }
            FilesystemType::Bitlocker => {
                all_warnings.push(format!(
                    "Partición #{}: volumen cifrado BitLocker (-FVE-FS-); requiere clave de recuperación antes de interpretar el sistema de archivos.",
                    part.partition_index
                ));
            }
            _ => {}
        }
    }

    let overwritten = annotate_cluster_collisions(&mut all_files);
    if overwritten.overwritten_count > 0 {
        all_warnings.push(format!(
            "Se detectaron {} archivo(s) borrado(s) cuyos clústeres fueron reasignados/sobrescritos por archivos activos.",
            overwritten.overwritten_count
        ));
        block_device.record_audit(
            1,
            "CLUSTER_COLLISION_CHECK",
            0,
            0,
            AuditStatus::Warn,
            &format!(
                "{} entrada(s) borrada(s) presentan colisión de clústeres con archivos activos.",
                overwritten.overwritten_count
            ),
        );
    }

    enrich_files_with_forensic_metadata(&mut block_device, &mut all_files);

    on_progress(emit_progress(
        &format!("analyze-{}", session_id),
        session_id,
        1,
        "ANALYSIS_DONE",
        100,
        device.capacity_bytes as i64,
        0,
        &format!(
            "Análisis completado: {} partición(es), {} entrada(s) indexadas.",
            partitions.len(),
            all_files.len()
        ),
    ));

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "partitions": partitions,
        "files": all_files,
        "warnings": all_warnings,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// readSectorHexOperation
// ---------------------------------------------------------------------------

pub fn read_sector_hex_operation(
    session_id: &str,
    device_id: &str,
    lba: u64,
    sector_count: u32,
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let mut block_device = open_block_device(&device, session_id)?;
    let dump = block_device.read_sector_hex_dump(lba, sector_count)?;
    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "dump": dump,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// extractFileOperation
// ---------------------------------------------------------------------------

/// Sanea un nombre recuperado para crear un archivo en Windows: conserva
/// `[A-Za-z0-9._-]`, sustituye el resto por `_` y evita nombres de dispositivo
/// reservados (`CON`, `NUL`, `COM1`…), que de otro modo escribirían en un
/// dispositivo en lugar de en el destino. Devuelve cadena vacía si no queda
/// nada utilizable (el llamador decide el fallback).
fn sanitize_export_file_name(raw: &str) -> String {
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    // Windows elimina puntos y espacios finales: normalizarlos evita rutas
    // engañosas y colisiones.
    let candidate = mapped.trim_end_matches(['.', ' ']);
    if candidate.is_empty() {
        return String::new();
    }
    // Los nombres de dispositivo se reservan también con extensión (`NUL.txt`).
    let stem = candidate
        .split('.')
        .next()
        .unwrap_or(candidate)
        .to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit()
            && stem.as_bytes()[3] != b'0');
    if reserved {
        format!("_{candidate}")
    } else {
        candidate.to_string()
    }
}

/// Separa un nombre en (raíz, extensión con punto). `.bashrc` no tiene
/// extensión a efectos de sufijos: se le añade ` (2)` al final.
fn split_export_name(file_name: &str) -> (&str, &str) {
    match file_name.rfind('.') {
        Some(index) if index > 0 => (&file_name[..index], &file_name[index..]),
        _ => (file_name, ""),
    }
}

/// Crea un archivo nuevo sin sobrescribir nada: si `file_name` ya existe en
/// `dir`, prueba `nombre (2).ext`, `nombre (3).ext`, etc. Usa `create_new`
/// (O_EXCL) para que la comprobación y la creación sean atómicas y no se pierda
/// una recuperación anterior por una carrera.
fn create_unique_export_file(dir: &Path, file_name: &str) -> std::io::Result<(PathBuf, fs::File)> {
    let (stem, extension) = split_export_name(file_name);
    let mut attempt: u64 = 1;
    loop {
        let candidate_name = if attempt == 1 {
            file_name.to_string()
        } else {
            format!("{stem} ({attempt}){extension}")
        };
        let candidate = dir.join(candidate_name);
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(file) => return Ok((candidate, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempt < 10_000 => {
                attempt = attempt.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    }
}

/// Entrega el contenido de una entrada recuperada por chunks, sin cargarlo
/// entero en memoria. Elija el extractor según el sistema de archivos.
fn stream_recovered_entry_content(
    device: &mut ReadOnlyBlockDevice,
    entry: &RecoveredFileEntry,
    sink: &mut dyn FnMut(&[u8]) -> EngineResult<()>,
) -> EngineResult<u64> {
    if entry.filesystem_type == FilesystemType::Ntfs {
        stream_ntfs_file_content(device, entry, sink)
    } else {
        stream_cluster_runs_content(device, entry, sink)
    }
}

pub fn extract_file_operation(
    session_id: &str,
    device_id: &str,
    entry: &RecoveredFileEntry,
    custom_output_dir: Option<&str>,
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let target_dir: PathBuf = match custom_output_dir {
        Some(dir) => resolve_path(dir),
        None => PathBuf::from(ensure_path_inside_base(
            &recovered_dir().to_string_lossy(),
            &recovered_dir().join(session_id).to_string_lossy(),
        )?),
    };
    // Security: destination MUST NEVER be the source device path or its parent
    let source_path = resolve_path(&device.source_path);
    let source_dir = source_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    if target_dir == source_path || target_dir == source_dir || target_dir.starts_with(&source_dir)
    {
        return Err(EngineError::new(
            EngineErrorCode::DESTINATION_SAME_AS_SOURCE,
            "Regla de seguridad: la unidad/carpeta de destino debe ser distinta a la de origen."
                .to_string(),
            false,
        ));
    }

    fs::create_dir_all(&target_dir)?;

    let safe_base = sanitize_export_file_name(&entry.name);
    let safe_name = if safe_base.is_empty() {
        // Igual que `recovered_${Date.now()}.bin` del TS.
        format!("recovered_{}.bin", chrono::Utc::now().timestamp_millis())
    } else {
        safe_base
    };
    // Valida que el nombre saneado no escape del destino antes de crear nada.
    ensure_path_inside_base(
        &target_dir.to_string_lossy(),
        &target_dir.join(&safe_name).to_string_lossy(),
    )?;

    let mut block_device = open_block_device(&device, session_id)?;

    // Nunca sobrescribir una recuperación anterior ni un archivo del usuario:
    // si ya existe, se usa `nombre (2).ext`, `nombre (3).ext`, etc.
    let (destination_path, destination_file) = create_unique_export_file(&target_dir, &safe_name)?;
    let actual_name = destination_path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| safe_name.clone());

    // Extracción en streaming: escribe a disco y calcula SHA-256 por chunks,
    // sin materializar el archivo completo en RAM.
    let mut hasher = Sha256::new();
    let mut bytes_written: u64 = 0;
    let write_result = (|| -> EngineResult<()> {
        let mut writer = std::io::BufWriter::new(destination_file);
        {
            let mut sink = |chunk: &[u8]| -> EngineResult<()> {
                writer.write_all(chunk)?;
                hasher.update(chunk);
                bytes_written = bytes_written.saturating_add(chunk.len() as u64);
                Ok(())
            };
            stream_recovered_entry_content(&mut block_device, entry, &mut sink)?;
        }
        writer.flush()?;
        Ok(())
    })();
    if let Err(err) = write_result {
        // No dejar un archivo parcial con un hash/registro engañoso.
        let _ = fs::remove_file(&destination_path);
        return Err(err);
    }
    let sha256 = hex::encode(hasher.finalize());

    let expected_bytes = entry.size_bytes;
    let incomplete = bytes_written < expected_bytes;
    if incomplete {
        // La lectura devolvió menos bytes de los declarados (sectores
        // irrecuperables o runs ausentes): el archivo exportado es válido pero
        // parcial, y debe quedar traza para no dar por completa la recuperación.
        block_device.record_audit(
            3,
            "EXPORT_RECOVERED_FILE_PARTIAL",
            entry.data_runs.first().map(|r| r.lcn).unwrap_or(0),
            bytes_written,
            AuditStatus::Warn,
            &format!(
                "Archivo \"{}\" recuperado de forma parcial: {} de {} bytes.",
                actual_name, bytes_written, expected_bytes
            ),
        );
    }

    block_device.record_audit(
        1,
        "EXPORT_RECOVERED_FILE",
        entry.data_runs.first().map(|r| r.lcn).unwrap_or(0),
        bytes_written,
        AuditStatus::Ok,
        &format!(
            "Archivo \"{}\" exportado a destino aislado ({}), SHA-256 {}...",
            actual_name,
            destination_path.display(),
            &sha256[0..12]
        ),
    );

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "destinationPath": destination_path.to_string_lossy().to_string(),
        "safeFileName": actual_name,
        "bytesWritten": bytes_written,
        "expectedBytes": expected_bytes,
        "incomplete": incomplete,
        "sha256": sha256,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// previewFileOperation
// ---------------------------------------------------------------------------

pub fn preview_file_operation(
    session_id: &str,
    device_id: &str,
    entry: &RecoveredFileEntry,
    max_bytes: usize,
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let mut block_device = open_block_device(&device, session_id)?;

    // Vista previa acotada: retiene solo `max_bytes` para mostrar, pero hashea
    // el contenido completo por streaming sin cargarlo entero en memoria.
    let mut retained: Vec<u8> = Vec::new();
    let mut hasher = Sha256::new();
    let mut bytes_read: u64 = 0;
    {
        let mut sink = |chunk: &[u8]| -> EngineResult<()> {
            bytes_read = bytes_read.saturating_add(chunk.len() as u64);
            if retained.len() < max_bytes {
                let take = (max_bytes - retained.len()).min(chunk.len());
                retained.extend_from_slice(&chunk[..take]);
            }
            hasher.update(chunk);
            Ok(())
        };
        stream_recovered_entry_content(&mut block_device, entry, &mut sink)?;
    }
    let full_sha = hex::encode(hasher.finalize());
    let slice: &[u8] = &retained;

    let printable = slice
        .iter()
        .filter(|&&b| {
            (0x20..=0x7e).contains(&b) || b == 0x09 || b == 0x0a || b == 0x0d || b >= 0xc0
        })
        .count();
    let is_likely_text = !slice.is_empty() && printable * 4 >= slice.len() * 3;
    let text_preview = if is_likely_text {
        String::from_utf8_lossy(slice).to_string()
    } else {
        String::new()
    };

    // TS: `slice.subarray(0, 512)` sobre la rebanada ya limitada por maxBytes.
    let hex_slice = &slice[0..std::cmp::min(slice.len(), 512)];
    let mut hex_lines = Vec::new();
    for (i, chunk) in hex_slice.chunks(16).enumerate() {
        let offset_hex = format!("{:08X}", i * 16);
        let bytes_hex: String = chunk
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(" ");
        let bytes_hex = format!("{:<47}", bytes_hex);
        let ascii: String = chunk
            .iter()
            .map(|b| {
                if (0x20..=0x7e).contains(b) {
                    *b as char
                } else {
                    '.'
                }
            })
            .collect();
        hex_lines.push(json!({
            "offsetHex": offset_hex,
            "bytesHex": bytes_hex,
            "ascii": ascii,
        }));
    }

    block_device.record_audit(
        1,
        "PREVIEW_FILE_READ_ONLY",
        entry.data_runs.first().map(|r| r.lcn).unwrap_or(0),
        slice.len() as u64,
        AuditStatus::Ok,
        &format!(
            "Vista previa segura de \"{}\" ({} bytes totales).",
            entry.name, bytes_read
        ),
    );

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "bytesRead": bytes_read,
        "isLikelyText": is_likely_text,
        "textPreview": text_preview,
        "hexLines": hex_lines,
        "sha256": full_sha,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// extractMultipleFilesToZipOperation
// ---------------------------------------------------------------------------

pub fn extract_multiple_files_to_zip_operation(
    session_id: &str,
    device_id: &str,
    entries: &[RecoveredFileEntry],
    custom_output_dir: Option<&str>,
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let target_dir: PathBuf = match custom_output_dir {
        Some(dir) => resolve_path(dir),
        None => PathBuf::from(ensure_path_inside_base(
            &recovered_dir().to_string_lossy(),
            &recovered_dir().join(session_id).to_string_lossy(),
        )?),
    };

    let source_path = resolve_path(&device.source_path);
    let source_dir = source_path
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("/"));
    if target_dir == source_path || target_dir == source_dir || target_dir.starts_with(&source_dir)
    {
        return Err(EngineError::new(
            EngineErrorCode::DESTINATION_SAME_AS_SOURCE,
            "Regla de seguridad: la unidad/carpeta de destino debe ser distinta a la de origen."
                .to_string(),
            false,
        ));
    }

    fs::create_dir_all(&target_dir)?;
    let zip_name = format!("recuperacion_{}.zip", session_id);
    let destination_path = PathBuf::from(ensure_path_inside_base(
        &target_dir.to_string_lossy(),
        &target_dir.join(&zip_name).to_string_lossy(),
    )?);

    let mut block_device = open_block_device(&device, session_id)?;

    let mut manifest_lines = vec![
        "Zainder Recovery Pro — Manifiesto de Recuperación".to_string(),
        format!("Sesión: {}", session_id),
        format!("Origen (solo lectura): {}", device.display_name),
        format!("Fecha UTC: {}", utc_now_iso()),
        "---".to_string(),
    ];

    // ZIP en streaming: cada archivo se lee del origen y se escribe al destino
    // por chunks; no se retiene la colección ni el archivo comprimido en RAM.
    let build_result = (|| -> EngineResult<(u64, String, usize)> {
        let file = fs::File::create(&destination_path)?;
        let mut zip = ZipStreamWriter::new(std::io::BufWriter::new(file));
        let mut written_files: usize = 0;
        let mut used_zip_names: std::collections::HashSet<String> =
            std::collections::HashSet::new();

        for entry in entries {
            if entry.is_directory {
                continue;
            }
            let rel_path = {
                let trimmed = entry.full_path.trim_start_matches('/');
                if trimmed.is_empty() {
                    entry.name.clone()
                } else {
                    trimmed.to_string()
                }
            };
            // Saneado + unicidad: evita Zip Slip y que dos homónimos se
            // sobrescriban al extraer el paquete.
            let rel_path = dedupe_name(&safe_zip_entry_name(&rel_path), &mut used_zip_names);
            zip.start_file(&rel_path)?;

            let mut hasher = Sha256::new();
            let mut item_len: u64 = 0;
            {
                let mut sink = |chunk: &[u8]| -> EngineResult<()> {
                    zip.write_all(chunk)?;
                    hasher.update(chunk);
                    item_len = item_len.saturating_add(chunk.len() as u64);
                    Ok(())
                };
                stream_recovered_entry_content(&mut block_device, entry, &mut sink)?;
            }
            let item_sha = hex::encode(hasher.finalize());
            written_files = written_files.saturating_add(1);

            manifest_lines.push(format!(
                "{} | {} bytes | {} | SHA-256: {}",
                rel_path,
                item_len,
                if entry.is_deleted {
                    "BORRADO"
                } else {
                    "ACTIVO"
                },
                item_sha
            ));
        }

        let manifest = format!("{}\n", manifest_lines.join("\n")).into_bytes();
        zip.start_file("_MANIFIESTO_SHA256.txt")?;
        zip.write_all(&manifest)?;

        let buffered = zip.finish()?;
        let file = buffered
            .into_inner()
            .map_err(|e| EngineError::internal(format!("Error volcando el ZIP a disco: {e}")))?;
        file.sync_all()?;
        drop(file);

        let sha256 = crate::util::sha256_file(&destination_path)?;
        let bytes_written = fs::metadata(&destination_path)?.len();
        Ok((bytes_written, sha256, written_files))
    })();

    let (bytes_written, sha256, written_files) = match build_result {
        Ok(values) => values,
        Err(err) => {
            let _ = fs::remove_file(&destination_path);
            return Err(err);
        }
    };

    block_device.record_audit(
        1,
        "EXPORT_RECOVERY_ZIP",
        0,
        bytes_written,
        AuditStatus::Ok,
        &format!(
            "Paquete ZIP \"{}\" ({} archivos) exportado a destino aislado, SHA-256 {}...",
            zip_name,
            written_files,
            &sha256[0..12]
        ),
    );

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "destinationPath": destination_path.to_string_lossy().to_string(),
        "safeFileName": zip_name,
        "bytesWritten": bytes_written,
        "sha256": sha256,
        "fileCount": written_files,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// verifySourceIntegrityOperation
// ---------------------------------------------------------------------------

pub fn verify_source_integrity_operation(
    session_id: &str,
    device_id: &str,
    expected_sha256: Option<&str>,
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let current_sha256 = compute_baseline_sha256(&device.source_path, device.capacity_bytes)?;
    let initial_sha256 = expected_sha256.unwrap_or(&current_sha256);
    let intact = current_sha256 == initial_sha256;
    let verified_at = utc_now_iso();

    let status = if intact {
        AuditStatus::Ok
    } else {
        AuditStatus::Warn
    };
    let partial = device.capacity_bytes > BASELINE_HASH_LIMIT;
    let hashed_bytes = device.capacity_bytes.min(BASELINE_HASH_LIMIT);
    let total_bytes = device.capacity_bytes;
    let detail = if intact {
        if partial {
            format!(
                "Huella parcial verificada: primeros {} MiB de {} MiB sin cambios. El resto del origen NO se comparó (SHA-256 {}...).",
                BASELINE_HASH_LIMIT / (1024 * 1024),
                total_bytes / (1024 * 1024),
                truncate_chars(&current_sha256, 16)
            )
        } else {
            format!(
                "Integridad verificada (0 bytes modificados): SHA-256 {}...",
                truncate_chars(&current_sha256, 16)
            )
        }
    } else if partial {
        format!(
            "Desajuste en la huella parcial (primeros {} MiB): esperado {}, actual {}",
            BASELINE_HASH_LIMIT / (1024 * 1024),
            truncate_chars(initial_sha256, 12),
            truncate_chars(&current_sha256, 12)
        )
    } else {
        format!(
            "Desajuste de hash origen: esperado {}, actual {}",
            truncate_chars(initial_sha256, 12),
            truncate_chars(&current_sha256, 12)
        )
    };

    Ok(json!({
        "initialSha256": initial_sha256,
        "currentSha256": current_sha256,
        "intact": intact,
        "partial": partial,
        "hashedBytes": hashed_bytes,
        "totalBytes": total_bytes,
        "verifiedAt": verified_at,
        "auditLogs": [{
            "sessionId": session_id,
            "timestamp": verified_at,
            "level": 0,
            "operation": "VERIFY_SOURCE_SHA256",
            "targetDevice": device.display_name,
            "offsetLba": 0,
            "lengthBytes": device.capacity_bytes.min(BASELINE_HASH_LIMIT),
            "status": status,
            "detail": detail,
        }],
    }))
}

/// Verificación de integridad completa (sin el tope de 64 MiB de la huella
/// base): delega en `integrity`, que hashea clon y origen completos con
/// SHA-256 estándar y persiste el estado cada 256 MiB para poder reanudar.
/// La cancelación es cooperativa y **no** modifica el estado de la sesión.
pub fn verify_full_integrity_operation(
    session_id: &str,
    device_id: &str,
    image_path: &str,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(EngineProgressEvent),
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    crate::integrity::verify_full_resumable_operation(
        session_id,
        &resolved.device,
        image_path,
        is_cancelled,
        on_progress,
    )
}

// ---------------------------------------------------------------------------
// runAcquireFastImageOperation
// ---------------------------------------------------------------------------

pub fn run_acquire_fast_image_operation(
    session_id: &str,
    device_id: &str,
    block_size_sectors: u32,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(Value),
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;
    let profile = resolved.profile.clone();

    let progress_adapter = |ev: EngineProgressEvent| {
        if let Ok(v) = serde_json::to_value(&ev) {
            on_progress(v);
        }
    };

    let ImageOperationResult {
        image_record,
        audit_logs,
    } = acquire_fast_image_operation(
        session_id,
        &device,
        profile.as_ref(),
        Some(block_size_sectors),
        None,
        is_cancelled,
        &progress_adapter,
    )?;

    Ok(json!({
        "imageRecord": image_record,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// runDeepRetryImageOperation
// ---------------------------------------------------------------------------

pub fn run_deep_retry_image_operation(
    session_id: &str,
    device_id: &str,
    max_retries: u32,
    split_pass: bool,
    reverse_pass: bool,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(Value),
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;
    let profile = resolved.profile.clone();

    let progress_adapter = |ev: EngineProgressEvent| {
        if let Ok(v) = serde_json::to_value(&ev) {
            on_progress(v);
        }
    };

    let ImageOperationResult {
        image_record,
        audit_logs,
    } = deep_retry_image_operation(
        session_id,
        &device,
        profile.as_ref(),
        Some(max_retries),
        Some(split_pass),
        Some(reverse_pass),
        None,
        is_cancelled,
        &progress_adapter,
    )?;

    Ok(json!({
        "imageRecord": image_record,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// runCarveUnallocatedOperation
// ---------------------------------------------------------------------------

pub fn run_carve_unallocated_operation(
    session_id: &str,
    device_id: &str,
    signatures: &[CarvedSignatureType],
    prefer_clone_image: bool,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(Value),
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let progress_adapter = |ev: EngineProgressEvent| {
        if let Ok(v) = serde_json::to_value(&ev) {
            on_progress(v);
        }
    };

    let carve_result = carve_unallocated_space_operation(
        session_id,
        &device,
        Some(signatures),
        Some(prefer_clone_image),
        None,
        is_cancelled,
        &progress_adapter,
    )?;

    Ok(json!({
        "carvedFiles": carve_result.carved_files,
        "sourceKind": carve_result.source_kind,
        "auditLogs": carve_result.audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// runDeepPartitionAndMftScanOperation
// ---------------------------------------------------------------------------

pub fn run_deep_partition_and_mft_scan_operation(
    session_id: &str,
    device_id: &str,
    existing_partitions: &[PartitionInfo],
    existing_files: &[RecoveredFileEntry],
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let mut block_device = open_block_device(&device, session_id)?;

    let deep_result = perform_deep_partition_and_mft_scan(
        &mut block_device,
        existing_partitions,
        existing_files,
    )?;

    let mut all_new_files = deep_result.new_orphan_files;

    for lost_part in &deep_result.merged_partitions[existing_partitions.len()..] {
        match lost_part.filesystem_type {
            FilesystemType::Ntfs => {
                let parsed = parse_ntfs_partition(&mut block_device, lost_part, false)?;
                all_new_files.extend(parsed.files);
            }
            FilesystemType::Fat32 => {
                let parsed = parse_fat32_partition(&mut block_device, lost_part, false)?;
                all_new_files.extend(parsed.files);
            }
            FilesystemType::Exfat => {
                let parsed = parse_exfat_partition(&mut block_device, lost_part, false)?;
                all_new_files.extend(parsed.files);
            }
            _ => {}
        }
    }

    enrich_files_with_forensic_metadata(&mut block_device, &mut all_new_files);
    let new_files_count = all_new_files.len() as u64;
    let mut merged_files: Vec<RecoveredFileEntry> = existing_files
        .iter()
        .cloned()
        .chain(all_new_files)
        .collect();
    let _ = annotate_cluster_collisions(&mut merged_files);

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    // Igual que el TS: `deepScan` se devuelve completo (`lostPartitions`,
    // `warnings`, ...) y `importedFilesCount` se sobrescribe con el total de
    // archivos nuevos ya enriquecidos (huérfanos + particiones recuperadas).
    let mut deep_scan = deep_result.deep_scan;
    deep_scan.imported_files_count = new_files_count;

    Ok(json!({
        "deepScan": deep_scan,
        "mergedPartitions": deep_result.merged_partitions,
        "mergedFiles": merged_files,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// runSearchRawDiskOperation
// ---------------------------------------------------------------------------

pub fn run_search_raw_disk_operation(
    session_id: &str,
    device_id: &str,
    query: &str,
    encoding: &str,
    max_matches: Option<u32>,
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let encoding_enum = match encoding {
        "ASCII" => SearchEncoding::Ascii,
        "UTF16LE" => SearchEncoding::Utf16Le,
        "HEX" => SearchEncoding::Hex,
        _ => SearchEncoding::Ascii,
    };

    let mut block_device = open_block_device(&device, session_id)?;

    let (matches, scanned_bytes) = search_raw_disk_operation(
        &mut block_device,
        query,
        encoding_enum,
        // TS: `options.maxMatches ?? 50` (undefined → 50; un 0 explícito → 1).
        max_matches.map(|m| m as u64).unwrap_or(50),
    )?;

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "matches": matches,
        "scannedBytes": scanned_bytes,
        "auditLogs": audit_logs,
    }))
}

// ---------------------------------------------------------------------------
// runComputeDiskEntropyOperation
// ---------------------------------------------------------------------------

pub fn run_compute_disk_entropy_operation(
    session_id: &str,
    device_id: &str,
    segment_count: u32,
) -> EngineResult<Value> {
    let resolved = resolve_device_for_operation(device_id)?;
    let device = resolved.device;

    let mut block_device = open_block_device(&device, session_id)?;

    let (segments, average_entropy) =
        compute_disk_entropy_operation(&mut block_device, segment_count as u64)?;

    let audit_logs = block_device.drain_audit_logs();
    block_device.close();

    Ok(json!({
        "segments": segments,
        "averageEntropy": average_entropy,
        "auditLogs": audit_logs,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::fat::extract_cluster_runs_content;
    use crate::parsers::ntfs::extract_ntfs_file_content;
    use crate::test_image::LAB_SAMPLES;

    const LAB_IMAGE_BYTES: u64 = 8 * 1024 * 1024;

    fn temp_samples_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "zainder-engine-test-{}-{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("crear directorio temporal de muestras");
        dir
    }

    fn open_image(device: &DiskDevice) -> ReadOnlyBlockDevice {
        ReadOnlyBlockDevice::open(
            &device.source_path,
            &OpenOptions {
                sector_size: Some(device.sector_size),
                known_size_bytes: Some(device.capacity_bytes),
                session_id: "ses-engine-test".to_string(),
                target_label: device.display_name.clone(),
                audit_sink_to_db: false,
            },
        )
        .expect("abrir imagen de laboratorio")
    }

    fn lab_device<'a>(devices: &'a [DiskDevice], id: &str) -> &'a DiskDevice {
        devices
            .iter()
            .find(|d| d.device_id == id)
            .unwrap_or_else(|| panic!("no se generó la muestra {id}"))
    }

    #[test]
    fn real_hardware_always_queries_smart_but_samples_do_not() {
        // Regresión: los discos reales también reciben un perfil con SMART por
        // defecto, así que usar `profile.is_none()` como condición saltaba la
        // consulta real y mostraba "salud desconocida" en todo el hardware.
        assert!(should_query_hardware_smart(true, false));
        assert!(!should_query_hardware_smart(true, true));
        assert!(!should_query_hardware_smart(false, false));
        assert!(!should_query_hardware_smart(false, true));
    }

    #[test]
    fn baseline_hash_is_skipped_for_lab_referral_and_mechanical_symptoms() {
        assert!(should_hash_baseline(false, RecommendedRoute::Level1Logical));
        assert!(should_hash_baseline(
            false,
            RecommendedRoute::Level2FastImage
        ));
        assert!(should_hash_baseline(
            false,
            RecommendedRoute::Level3DeepImage
        ));
        assert!(!should_hash_baseline(
            false,
            RecommendedRoute::Level5LabReferral
        ));
        assert!(!should_hash_baseline(true, RecommendedRoute::Level1Logical));
    }

    /// Perfil SMART sintético de una muestra (lo que `run_triage_operation`
    /// resuelve desde `enumerate_devices_with_scope`).
    fn lab_spec(id: &str) -> &'static crate::test_image::LabSampleSpec {
        LAB_SAMPLES
            .iter()
            .find(|s| s.device_id == id)
            .unwrap_or_else(|| panic!("no existe la especificación de la muestra {id}"))
    }

    fn file_named<'a>(files: &'a [RecoveredFileEntry], name: &str) -> &'a RecoveredFileEntry {
        files
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("no se indexó el archivo {name}"))
    }

    #[test]
    fn uploaded_device_id_matches_ts_sanitization() {
        // El TS usa `replace(/[^a-zA-Z0-9_-]/g, '_')`: puntos, espacios y
        // caracteres no ASCII pasan a `_`, pero `_` y `-` se conservan.
        assert_eq!(uploaded_device_id("disco.img"), "upload-disco_img");
        assert_eq!(
            uploaded_device_id("Mi Disco (copia).dd"),
            "upload-Mi_Disco__copia__dd"
        );
        assert_eq!(
            uploaded_device_id("nvme_2026-01-02.raw"),
            "upload-nvme_2026-01-02_raw"
        );
        assert_eq!(uploaded_device_id("ñandú.vhd"), "upload-_and__vhd");
    }

    #[test]
    fn unique_export_file_never_overwrites_previous_recoveries() {
        let dir = std::env::temp_dir().join(format!(
            "zainder-unique-export-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        fs::create_dir_all(&dir).expect("directorio temporal");

        let (first, mut first_file) =
            create_unique_export_file(&dir, "informe.txt").expect("primer archivo");
        first_file.write_all(b"primero").expect("escribir primero");
        drop(first_file);
        let (second, mut second_file) =
            create_unique_export_file(&dir, "informe.txt").expect("segundo archivo");
        second_file.write_all(b"segundo").expect("escribir segundo");
        drop(second_file);
        let (dot_first, _) = create_unique_export_file(&dir, ".bashrc").expect("archivo oculto");
        let (dot_second, _) =
            create_unique_export_file(&dir, ".bashrc").expect("archivo oculto duplicado");

        assert_eq!(
            first.file_name().and_then(|n| n.to_str()),
            Some("informe.txt")
        );
        assert_eq!(
            second.file_name().and_then(|n| n.to_str()),
            Some("informe (2).txt")
        );
        assert_eq!(
            dot_first.file_name().and_then(|n| n.to_str()),
            Some(".bashrc")
        );
        assert_eq!(
            dot_second.file_name().and_then(|n| n.to_str()),
            Some(".bashrc (2)")
        );
        // El contenido anterior debe permanecer intacto.
        assert_eq!(fs::read(&first).expect("leer primero"), b"primero");
        assert_eq!(fs::read(&second).expect("leer segundo"), b"segundo");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn export_file_name_blocks_windows_devices_and_traversal() {
        // Nombres de dispositivo DOS: escribir "NUL" crearía/abriría el
        // dispositivo nulo, no un archivo, y el registro de exportación mentiría.
        assert_eq!(sanitize_export_file_name("NUL"), "_NUL");
        assert_eq!(sanitize_export_file_name("con.txt"), "_con.txt");
        assert_eq!(sanitize_export_file_name("COM1"), "_COM1");
        assert_eq!(sanitize_export_file_name("LPT9.log"), "_LPT9.log");
        // COM0 no es un dispositivo reservado.
        assert_eq!(sanitize_export_file_name("COM0"), "COM0");
        // Separadores y caracteres inválidos se sustituyen: no se puede escapar
        // del directorio de destino.
        assert_eq!(sanitize_export_file_name("..\\evil.txt"), ".._evil.txt");
        assert_eq!(
            sanitize_export_file_name("../../etc/passwd"),
            ".._.._etc_passwd"
        );
        // Windows recorta puntos/espacios finales.
        assert_eq!(sanitize_export_file_name("report."), "report");
        assert_eq!(sanitize_export_file_name(""), "");
        // Solo puntos → vacío, para que el llamador use el nombre de reserva.
        assert_eq!(sanitize_export_file_name(".."), "");
    }

    #[test]
    fn lab_samples_are_generated_and_listed() {
        let dir = temp_samples_dir("samples");
        let devices = ensure_lab_sample_images(&dir);

        assert_eq!(devices.len(), LAB_SAMPLES.len());
        for device in &devices {
            let path = Path::new(&device.source_path);
            assert!(path.is_file(), "falta la imagen {}", device.source_path);
            assert_eq!(
                fs::metadata(path).expect("stat imagen").len(),
                LAB_IMAGE_BYTES
            );
            assert_eq!(device.capacity_bytes, LAB_IMAGE_BYTES);
            assert!(device.is_sample_lab_image);
            assert!(device.is_read_only_verified);
        }

        // Segunda pasada: no debe regenerar ni duplicar nada.
        let again = ensure_lab_sample_images(&dir);
        assert_eq!(again.len(), devices.len());
        let listed = list_existing_lab_sample_images(&dir);
        assert_eq!(listed.len(), devices.len());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ntfs_lab_image_triage_parse_and_extract() {
        let dir = temp_samples_dir("ntfs");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-ntfs-gpt-01");
        let mut block = open_image(device);

        // --- Nivel 0: triaje ---
        let report =
            evaluate_level0_triage("ses-ntfs", device, &mut block, &smart_telemetry_default())
                .expect("triaje de la imagen NTFS");
        assert_eq!(report.device_id, "lab-ntfs-gpt-01");
        assert_eq!(report.overall_risk, RiskLevel::NOMINAL);
        assert_eq!(report.recommended_route, RecommendedRoute::Level1Logical);
        assert!(!report.bitlocker_detected);
        assert!(report.allow_direct_logical_analysis);

        // --- Tabla de particiones GPT ---
        let parsed = parse_partitions(&mut block).expect("parsear GPT");
        assert_eq!(parsed.partitions.len(), 1);
        let part = &parsed.partitions[0];
        assert_eq!(part.scheme, PartitionScheme::GPT);
        assert_eq!(part.filesystem_type, FilesystemType::Ntfs);
        assert_eq!(part.volume_label, "Datos_Trabajo_NTFS");
        assert_eq!(part.start_lba, 2048);

        // --- Árbol $MFT (activos y eliminados) ---
        let ntfs = parse_ntfs_partition(&mut block, part, false).expect("parsear NTFS");
        for expected in [
            "contrato_2026.txt",
            "presupuesto_2026.csv",
            "clave_respaldo_borrada.txt",
            "informe_confidencial_eliminado.txt",
            "Documentos",
            "Proyectos",
        ] {
            file_named(&ntfs.files, expected);
        }

        let deleted_resident = file_named(&ntfs.files, "clave_respaldo_borrada.txt");
        assert!(deleted_resident.is_deleted);
        assert!(deleted_resident.is_resident);
        let payload = extract_ntfs_file_content(&mut block, deleted_resident)
            .expect("extraer residente eliminado");
        assert!(String::from_utf8_lossy(&payload).contains("RESPALDO_LOCAL_RECUPERABLE"));

        let deleted_nonresident = file_named(&ntfs.files, "informe_confidencial_eliminado.txt");
        assert!(deleted_nonresident.is_deleted);
        assert!(!deleted_nonresident.is_resident);
        assert!(!deleted_nonresident.data_runs.is_empty());
        let payload = extract_ntfs_file_content(&mut block, deleted_nonresident)
            .expect("extraer no residente eliminado");
        assert!(String::from_utf8_lossy(&payload).contains("INFORME FORENSE CONFIDENCIAL"));

        let active_csv = file_named(&ntfs.files, "presupuesto_2026.csv");
        let payload =
            extract_ntfs_file_content(&mut block, active_csv).expect("extraer CSV activo");
        assert!(String::from_utf8_lossy(&payload).contains("fecha,concepto"));

        // --- Auditoría en memoria ---
        let audit = block.drain_audit_logs();
        assert!(!audit.is_empty());
        assert!(audit
            .iter()
            .all(|entry| entry.session_id == "ses-engine-test"));
        block.close();

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fat32_lab_image_parses_deleted_entries() {
        let dir = temp_samples_dir("fat32");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-fat32-usb-02");
        let mut block = open_image(device);

        let parsed = parse_partitions(&mut block).expect("parsear MBR");
        assert_eq!(parsed.partitions.len(), 1);
        let part = &parsed.partitions[0];
        assert_eq!(part.scheme, PartitionScheme::MBR);
        assert_eq!(part.filesystem_type, FilesystemType::Fat32);
        // El campo de etiqueta del BPB mide 11 bytes; la muestra del TS escribe
        // "USB_RESPALDO" (12), por lo que el valor real queda truncado igual
        // que en el servidor Node.
        assert_eq!(part.volume_label, "USB_RESPALD");

        let fat = parse_fat32_partition(&mut block, part, false).expect("parsear FAT32");
        let active = file_named(&fat.files, "leeme_usb.txt");
        assert!(!active.is_deleted);
        assert!(file_named(&fat.files, "Fotos_Vacaciones").is_directory);

        let deleted_notes = file_named(&fat.files, "notas_borradas.md");
        assert!(deleted_notes.is_deleted);
        let payload = extract_cluster_runs_content(&mut block, deleted_notes)
            .expect("extraer notas borradas");
        assert!(String::from_utf8_lossy(&payload).contains("NOTAS PERSONALES BORRADAS"));

        let deleted_photo_index = file_named(&fat.files, "fotos_viaje_indice.txt");
        assert!(deleted_photo_index.is_deleted);
        let payload = extract_cluster_runs_content(&mut block, deleted_photo_index)
            .expect("extraer índice borrado");
        assert!(String::from_utf8_lossy(&payload).contains("IMG_2026_001.JPG"));

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn exfat_lab_image_parses_deleted_and_cycle_safely() {
        let dir = temp_samples_dir("exfat");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-exfat-corrupt-03");
        let mut block = open_image(device);

        let parsed = parse_partitions(&mut block).expect("parsear MBR exFAT");
        assert_eq!(parsed.partitions.len(), 1);
        let part = &parsed.partitions[0];
        assert_eq!(part.filesystem_type, FilesystemType::Exfat);

        let exfat = parse_exfat_partition(&mut block, part, true).expect("parsear exFAT");
        assert!(!file_named(&exfat.files, "bitacora_sd.txt").is_deleted);

        let deleted = file_named(&exfat.files, "clip_0042_borrado.log");
        assert!(deleted.is_deleted);
        let payload =
            extract_cluster_runs_content(&mut block, deleted).expect("extraer clip borrado");
        assert!(String::from_utf8_lossy(&payload).contains("CLIP_0042_RECUPERABLE"));

        let cyclic = file_named(&exfat.files, "cadena_ciclica_corrupta.bin");
        assert!(
            cyclic.warnings.iter().any(|w| w.contains("Ciclo infinito")),
            "se esperaba aviso de ciclo FAT, obtenido: {:?}",
            cyclic.warnings
        );
        assert!(
            exfat
                .warnings
                .iter()
                .any(|w| w.contains("truncado") || w.contains("truncada")),
            "se esperaba aviso de EntrySet truncado, obtenido: {:?}",
            exfat.warnings
        );

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn nvme_critical_warning_without_media_errors_recommends_level3() {
        let dir = temp_samples_dir("critical-warning");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-degraded-hdd-06");
        let mut block = open_image(device);

        let mut smart = smart_telemetry_default();
        smart.smart_supported = true;
        smart.attributes = vec![
            SmartAttribute {
                id: 0,
                name: "Critical_Warning".to_string(),
                raw_value: 4.0,
                normalized: 0,
                threshold: 0,
                status: RiskLevel::CRITICO,
                unit: None,
            },
            SmartAttribute {
                id: 233,
                name: "Percentage_Used".to_string(),
                raw_value: 95.0,
                normalized: 5,
                threshold: 90,
                status: RiskLevel::CRITICO,
                unit: Some("%".to_string()),
            },
        ];

        let report = evaluate_level0_triage("ses-critical-warning", device, &mut block, &smart)
            .expect("triaje con advertencia crítica NVMe");
        assert_eq!(report.overall_risk, RiskLevel::CRITICO);
        assert_eq!(report.recommended_route, RecommendedRoute::Level3DeepImage);
        assert!(report.requires_explicit_risk_ack);
        assert!(report
            .advisories
            .iter()
            .any(|a| a.code == "SMART_CRITICAL_ATTRIBUTE" && a.severity == RiskLevel::CRITICO));
        assert!(report
            .advisories
            .iter()
            .any(|a| a.title.contains("Critical_Warning")));

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn bitlocker_lab_image_triage_flags_encryption() {
        let dir = temp_samples_dir("bitlocker");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-nvme-bitlocker-04");
        let mut block = open_image(device);

        let parsed = parse_partitions(&mut block).expect("parsear GPT BitLocker");
        assert_eq!(parsed.partitions.len(), 1);
        let part = &parsed.partitions[0];
        assert_eq!(part.filesystem_type, FilesystemType::Bitlocker);
        assert!(part.is_encrypted);
        assert_eq!(part.volume_label, "Sistema_NVMe_Cifrado");

        let report = evaluate_level0_triage(
            "ses-bitlocker",
            device,
            &mut block,
            &smart_telemetry_default(),
        )
        .expect("triaje BitLocker");
        assert!(report.bitlocker_detected);
        assert_eq!(report.bitlocker_partition_offsets, vec![2048]);
        assert!(report
            .advisories
            .iter()
            .any(|a| a.code == "BITLOCKER_DETECTED"));

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failing_hdd_lab_image_triage_requires_lab_referral() {
        let dir = temp_samples_dir("failing-hdd");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-failing-hdd-05");
        let spec = lab_spec("lab-failing-hdd-05");
        let mut block = open_image(device);

        // La muestra con fallo mecánico reutiliza el layout FAT32 con archivos
        // borrados: el triaje debe seguir siendo capaz de leer las cabeceras.
        let parsed = parse_partitions(&mut block).expect("parsear MBR de la muestra con fallo");
        assert_eq!(parsed.partitions.len(), 1);
        assert_eq!(parsed.partitions[0].filesystem_type, FilesystemType::Fat32);

        let report = evaluate_level0_triage("ses-failing", device, &mut block, &spec.profile.smart)
            .expect("triaje de la muestra con fallo mecánico");

        // Síntomas mecánicos ⇒ parada obligatoria y derivación a laboratorio.
        assert_eq!(report.overall_risk, RiskLevel::CRITICO);
        assert_eq!(
            report.recommended_route,
            RecommendedRoute::Level5LabReferral
        );
        assert!(!report.allow_direct_logical_analysis);
        assert!(report.mechanical_symptoms);
        assert_eq!(report.smart.reallocated_sectors, 412);
        assert_eq!(report.smart.pending_sectors, 64);
        assert_eq!(report.smart.uncorrectable_sectors, 18);
        assert!(report
            .advisories
            .iter()
            .any(|a| a.code == "MECH_SYMPTOMS" && a.severity == RiskLevel::CRITICO));
        assert!(report
            .advisories
            .iter()
            .any(|a| a.code == "SMART_BAD_SECTORS" && a.severity == RiskLevel::CRITICO));

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn degraded_hdd_lab_image_triage_recommends_level3_and_flags_collision() {
        let dir = temp_samples_dir("degraded-hdd");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-degraded-hdd-06");
        let spec = lab_spec("lab-degraded-hdd-06");
        let mut block = open_image(device);

        let parsed = parse_partitions(&mut block).expect("parsear GPT de la muestra degradada");
        assert_eq!(parsed.partitions.len(), 1);
        let part = &parsed.partitions[0];
        assert_eq!(part.scheme, PartitionScheme::GPT);
        assert_eq!(part.filesystem_type, FilesystemType::Ntfs);
        assert_eq!(part.start_lba, 2048);

        // Sectores pendientes sin daño mecánico ⇒ imagen Nivel 3, no parada total.
        let report =
            evaluate_level0_triage("ses-degraded", device, &mut block, &spec.profile.smart)
                .expect("triaje de la muestra con sectores pendientes");
        assert_eq!(report.overall_risk, RiskLevel::CRITICO);
        assert_eq!(report.recommended_route, RecommendedRoute::Level3DeepImage);
        assert!(report.allow_direct_logical_analysis);
        assert!(!report.mechanical_symptoms);
        assert_eq!(report.smart.pending_sectors, 14);
        assert!(report
            .advisories
            .iter()
            .any(|a| a.code == "SMART_BAD_SECTORS" && a.severity == RiskLevel::CRITICO));
        assert!(report
            .advisories
            .iter()
            .any(|a| a.code == "IO_INSTABILITY" && a.severity == RiskLevel::PRECAUCION));
        assert!(!report.advisories.iter().any(|a| a.code == "MECH_SYMPTOMS"));

        // El MFT sintético contiene un borrado intacto y otro sobrescrito por un
        // archivo activo que reclama el mismo clúster (LCN 22).
        let mut ntfs =
            parse_ntfs_partition(&mut block, part, false).expect("parsear NTFS degradado");
        assert!(!file_named(&ntfs.files, "contabilidad_actual.csv").is_deleted);
        let intact = file_named(&ntfs.files, "borrador_intacto.txt");
        assert!(intact.is_deleted);
        let overwritten = file_named(&ntfs.files, "borrador_sobrescrito.txt");
        assert!(overwritten.is_deleted);

        let payload =
            extract_ntfs_file_content(&mut block, intact).expect("extraer borrado intacto");
        assert!(String::from_utf8_lossy(&payload).contains("RESPALDO INTACTO"));

        let collisions = annotate_cluster_collisions(&mut ntfs.files);
        assert_eq!(collisions.overwritten_count, 1);
        let overwritten = file_named(&ntfs.files, "borrador_sobrescrito.txt");
        assert_eq!(overwritten.recovery_confidence, RecoveryConfidence::NULA);
        assert!(overwritten
            .warnings
            .iter()
            .any(|w| w.contains("Colisión de clústeres")));
        // El borrado intacto conserva su confianza y no recibe avisos de colisión.
        let intact = file_named(&ntfs.files, "borrador_intacto.txt");
        assert_ne!(intact.recovery_confidence, RecoveryConfidence::NULA);
        assert!(!intact
            .warnings
            .iter()
            .any(|w| w.contains("Colisión de clústeres")));

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn deep_scan_recovers_lost_ntfs_partition_and_orphan_mft_records() {
        let dir = temp_samples_dir("deep-scan");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-degraded-hdd-06");
        let mut block = open_image(device);

        // Sin tabla de particiones previa: el escaneo debe reconstruir el
        // volumen NTFS del LBA 2048 y rescatar sus registros FILE huérfanos.
        let result = perform_deep_partition_and_mft_scan(&mut block, &[], &[])
            .expect("escaneo profundo de la muestra degradada");

        assert_eq!(result.deep_scan.lost_partitions.len(), 1);
        let lost = &result.deep_scan.lost_partitions[0];
        assert_eq!(lost.start_lba, 2048);
        assert_eq!(lost.filesystem_type, FilesystemType::Ntfs);
        assert!(!lost.is_backup_boot_sector);
        assert!(!lost.already_mapped);
        assert_eq!(result.deep_scan.imported_partitions_count, 1);
        assert_eq!(result.merged_partitions.len(), 1);
        assert_eq!(result.merged_partitions[0].start_lba, 2048);

        // Registros 20 (directorio), 21, 22 y 23; los dos últimos eliminados.
        assert_eq!(result.deep_scan.orphan_mft_count, 4);
        assert_eq!(result.deep_scan.imported_files_count, 4);
        assert!(result
            .new_orphan_files
            .iter()
            .any(|f| f.name == "Auditoria" && f.is_directory));
        let overwritten = result
            .new_orphan_files
            .iter()
            .find(|f| f.name == "borrador_sobrescrito.txt")
            .expect("registro huérfano borrador_sobrescrito.txt");
        assert!(overwritten.is_deleted);
        assert!(!overwritten.is_resident);
        assert_eq!(overwritten.recovery_confidence, RecoveryConfidence::MEDIA);
        let intact = result
            .new_orphan_files
            .iter()
            .find(|f| f.name == "borrador_intacto.txt")
            .expect("registro huérfano borrador_intacto.txt");
        assert!(intact.is_deleted);
        assert!(!intact.data_runs.is_empty());

        // El escaneo deja constancia en la auditoría del dispositivo.
        let audit = block.drain_audit_logs();
        assert!(audit
            .iter()
            .any(|e| e.operation == "DEEP_PARTITION_MFT_SCAN"));

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn fast_image_and_carve_return_internal_audit_logs() {
        let dir = temp_samples_dir("imaging-audit");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-ntfs-gpt-01");
        // Destino fuera del directorio de muestras (regla de seguridad).
        let out_root = std::env::temp_dir().join(format!(
            "zainder-imaging-audit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let image_out = out_root.join("imagenes");
        let carve_out = out_root.join("carving");
        let image_out_str = image_out.to_string_lossy().to_string();
        let carve_out_str = carve_out.to_string_lossy().to_string();
        let no_progress = |_: crate::contract::EngineProgressEvent| {};

        let fast = crate::imaging::acquire_fast_image_operation(
            "ses-img-audit",
            device,
            None,
            Some(8),
            Some(&image_out_str),
            None,
            &no_progress,
        )
        .expect("imagen rápida Nivel 2");

        let ops: Vec<&str> = fast
            .audit_logs
            .iter()
            .map(|e| e.operation.as_str())
            .collect();
        // Igual que `auditSink: auditLogs` del TS: se incluyen la apertura en
        // solo lectura, las lecturas de la pasada y la exportación final.
        assert!(ops.contains(&"OPEN_READ_ONLY"));
        assert!(ops.contains(&"FAST_IMAGE_READ"));
        assert_eq!(ops.last().copied(), Some("EXPORT_SECTOR_IMAGE"));

        let carved = crate::imaging::carve_unallocated_space_operation(
            "ses-img-audit",
            device,
            None,
            Some(false), // forzar origen solo lectura (no hay clon en images_dir)
            Some(&carve_out_str),
            None,
            &no_progress,
        )
        .expect("carving Nivel 4");

        let carve_ops: Vec<&str> = carved
            .audit_logs
            .iter()
            .map(|e| e.operation.as_str())
            .collect();
        assert!(carve_ops.contains(&"OPEN_READ_ONLY"));
        assert!(carve_ops.contains(&"CARVE_RAW_SCAN"));
        assert_eq!(carve_ops.last().copied(), Some("CARVE_UNALLOCATED_DONE"));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&out_root);
    }

    #[test]
    fn search_and_entropy_cover_scan_window() {
        let dir = temp_samples_dir("search");
        let devices = ensure_lab_sample_images(&dir);
        let device = lab_device(&devices, "lab-ntfs-gpt-01");
        let mut block = open_image(device);

        let (matches, scanned) = search_raw_disk_operation(
            &mut block,
            "RESPALDO_LOCAL_RECUPERABLE",
            SearchEncoding::Ascii,
            10,
        )
        .expect("búsqueda ASCII");
        assert_eq!(scanned, LAB_IMAGE_BYTES);
        assert!(!matches.is_empty());
        assert!(matches[0]
            .snippet_ascii
            .contains("RESPALDO_LOCAL_RECUPERABLE"));

        let (hex_matches, _) =
            search_raw_disk_operation(&mut block, "4E 54 46 53", SearchEncoding::Hex, 5)
                .expect("búsqueda HEX");
        assert!(!hex_matches.is_empty());

        let (segments, average) =
            compute_disk_entropy_operation(&mut block, 0).expect("entropía Shannon");
        assert_eq!(segments.len(), 64);
        assert!((0.0..=8.0).contains(&average));
        for (i, segment) in segments.iter().enumerate() {
            assert_eq!(segment.segment_index, i as u64);
            assert!((0.0..=8.0).contains(&segment.shannon_entropy));
            assert!((0.0..=1.0).contains(&segment.zero_ratio));
            assert!(segment.end_lba >= segment.start_lba);
        }

        let audit = block.drain_audit_logs();
        assert!(audit.iter().any(|e| e.operation == "RAW_BINARY_SEARCH"));
        assert!(audit.iter().any(|e| e.operation == "DISK_SHANNON_ENTROPY"));

        block.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn carving_finds_artifacts_beyond_first_16_mib() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = std::env::temp_dir().join(format!(
            "zainder-carve-window-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("directorio temporal");
        let img_path = dir.join("big.img");
        let total: u64 = 20 * 1024 * 1024;
        let offset: u64 = 18 * 1024 * 1024;

        // Imagen dispersa de 20 MiB con un PNG válido en el MiB 18: la ventana
        // antigua (primeros 16 MiB) no lo veía.
        let file = fs::File::create(&img_path).expect("crear imagen");
        file.set_len(total).expect("dimensionar imagen");
        drop(file);
        let mut png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&[0u8; 16]);
        png.extend_from_slice(&[b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(&img_path)
                .expect("abrir imagen para escribir artefacto");
            f.seek(SeekFrom::Start(offset)).expect("buscar offset");
            f.write_all(&png).expect("escribir PNG");
            f.sync_all().expect("sincronizar");
        }

        let device = DiskDevice {
            id: None,
            device_id: "carve-window".to_string(),
            display_name: "carve-window".to_string(),
            model: "test".to_string(),
            serial_number: "test".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total,
            sector_size: 512,
            total_sectors: total / 512,
            source_path: img_path.to_string_lossy().to_string(),
            is_sample_lab_image: true,
            is_read_only_verified: true,
            is_system_block_device: Some(false),
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: "prueba de ventana de carving".to_string(),
        };
        let out_dir = std::env::temp_dir().join(format!(
            "zainder-carve-window-out-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&out_dir);
        fs::create_dir_all(&out_dir).expect("directorio de salida");
        let no_progress = |_: crate::contract::EngineProgressEvent| {};

        let result = crate::imaging::carve_unallocated_space_operation(
            "carve-window",
            &device,
            None,
            Some(false),
            Some(out_dir.to_string_lossy().as_ref()),
            None,
            &no_progress,
        )
        .expect("carving Nivel 4");

        assert_eq!(
            result.carved_files.len(),
            1,
            "debe encontrar el PNG del MiB 18"
        );
        let found = &result.carved_files[0];
        assert_eq!(found.signature_id, CarvedSignatureType::PNG);
        assert_eq!(found.byte_offset, offset);
        assert!(found.has_valid_footer);
        assert!(Path::new(&found.recovered_path).is_file());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn carving_classifies_heic_and_avif_iso_bmff_brands() {
        use std::io::{Seek, SeekFrom, Write};

        fn iso_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let size = 8 + payload.len() as u32;
            let mut out = size.to_be_bytes().to_vec();
            out.extend_from_slice(kind);
            out.extend_from_slice(payload);
            out
        }

        fn iso_bmff_artifact(major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
            let mut ftyp_payload = major.to_vec();
            ftyp_payload.extend_from_slice(&[0u8; 4]); // minor_version
            for brand in compatible {
                ftyp_payload.extend_from_slice(*brand);
            }
            let mut out = iso_box(b"ftyp", &ftyp_payload);
            out.extend_from_slice(&iso_box(b"mdat", &[0u8; 16]));
            out
        }

        let dir = std::env::temp_dir().join(format!(
            "zainder-carve-iso-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("directorio temporal");
        let img_path = dir.join("iso.img");
        let total: u64 = 2 * 1024 * 1024;
        let heic_offset: u64 = 256 * 1024;
        let avif_offset: u64 = 512 * 1024;
        let heic = iso_bmff_artifact(b"heic", &[b"mif1", b"heic"]);
        let avif = iso_bmff_artifact(b"mif1", &[b"avif", b"mif1"]);

        let file = fs::File::create(&img_path).expect("crear imagen");
        file.set_len(total).expect("dimensionar imagen");
        drop(file);
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(&img_path)
                .expect("abrir imagen");
            f.seek(SeekFrom::Start(heic_offset)).expect("offset HEIC");
            f.write_all(&heic).expect("escribir HEIC");
            f.seek(SeekFrom::Start(avif_offset)).expect("offset AVIF");
            f.write_all(&avif).expect("escribir AVIF");
            f.sync_all().expect("sincronizar");
        }

        let device = DiskDevice {
            id: None,
            device_id: "carve-iso".to_string(),
            display_name: "carve-iso".to_string(),
            model: "test".to_string(),
            serial_number: "test".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total,
            sector_size: 512,
            total_sectors: total / 512,
            source_path: img_path.to_string_lossy().to_string(),
            is_sample_lab_image: true,
            is_read_only_verified: true,
            is_system_block_device: Some(false),
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: "prueba HEIC/AVIF".to_string(),
        };
        let out_dir = std::env::temp_dir().join(format!(
            "zainder-carve-iso-out-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&out_dir);
        fs::create_dir_all(&out_dir).expect("directorio de salida");
        let no_progress = |_: crate::contract::EngineProgressEvent| {};
        let sigs = [CarvedSignatureType::HEIC, CarvedSignatureType::AVIF];

        let result = crate::imaging::carve_unallocated_space_operation(
            "carve-iso",
            &device,
            Some(&sigs),
            Some(false),
            Some(out_dir.to_string_lossy().as_ref()),
            None,
            &no_progress,
        )
        .expect("carving HEIC/AVIF");

        assert_eq!(result.carved_files.len(), 2, "debe hallar HEIC y AVIF");
        let found_heic = result
            .carved_files
            .iter()
            .find(|f| f.signature_id == CarvedSignatureType::HEIC)
            .expect("HEIC clasificado");
        assert_eq!(found_heic.extension, "heic");
        assert_eq!(found_heic.byte_offset, heic_offset);
        assert!(found_heic.has_valid_footer);
        let found_avif = result
            .carved_files
            .iter()
            .find(|f| f.signature_id == CarvedSignatureType::AVIF)
            .expect("AVIF clasificado");
        assert_eq!(found_avif.extension, "avif");
        assert_eq!(found_avif.byte_offset, avif_offset);
        assert!(found_avif.has_valid_footer);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn carving_handles_overlap_and_window_boundary() {
        use std::io::{Seek, SeekFrom, Write};

        fn write_png_at(path: &Path, offset: u64, payload: &[u8]) {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(path)
                .expect("abrir imagen para escribir PNG");
            f.seek(SeekFrom::Start(offset)).expect("buscar offset");
            f.write_all(payload).expect("escribir PNG");
            f.sync_all().expect("sincronizar");
        }

        // PNG mínimo reconocible: cabecera, relleno y chunk IEND.
        fn png_with_padding(padding: usize) -> Vec<u8> {
            let mut png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
            png.extend_from_slice(&vec![0u8; padding]);
            png.extend_from_slice(&[b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
            png
        }

        let dir = std::env::temp_dir().join(format!(
            "zainder-carve-overlap-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("directorio temporal");
        let img_path = dir.join("overlap.img");
        let total: u64 = 32 * 1024 * 1024;

        // 1 MiB: solo la primera ventana lo ve.
        // 13 MiB: cae en la zona de solape (12..16 MiB), la ven dos ventanas.
        // 16 MiB - 512: empieza en la primera ventana pero su cola (>512 B)
        // cruza el límite, así que solo la segunda ventana puede completarlo.
        let offsets: [u64; 3] = [1024 * 1024, 13 * 1024 * 1024, 16 * 1024 * 1024 - 512];
        let file = fs::File::create(&img_path).expect("crear imagen");
        file.set_len(total).expect("dimensionar imagen");
        drop(file);
        let small = png_with_padding(16);
        let crossing = png_with_padding(540);
        write_png_at(&img_path, offsets[0], &small);
        write_png_at(&img_path, offsets[1], &small);
        write_png_at(&img_path, offsets[2], &crossing);

        let device = DiskDevice {
            id: None,
            device_id: "carve-overlap".to_string(),
            display_name: "carve-overlap".to_string(),
            model: "test".to_string(),
            serial_number: "test".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total,
            sector_size: 512,
            total_sectors: total / 512,
            source_path: img_path.to_string_lossy().to_string(),
            is_sample_lab_image: true,
            is_read_only_verified: true,
            is_system_block_device: Some(false),
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: "prueba de solape y límite de ventana".to_string(),
        };
        let out_dir = std::env::temp_dir().join(format!(
            "zainder-carve-overlap-out-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&out_dir);
        fs::create_dir_all(&out_dir).expect("directorio de salida");
        let no_progress = |_: crate::contract::EngineProgressEvent| {};

        let result = crate::imaging::carve_unallocated_space_operation(
            "carve-overlap",
            &device,
            None,
            Some(false),
            Some(out_dir.to_string_lossy().as_ref()),
            None,
            &no_progress,
        )
        .expect("carving Nivel 4");

        // Exactamente tres artefactos: la deduplicación por offset absoluto
        // impide que el PNG de la zona de solape se registre dos veces.
        assert_eq!(
            result.carved_files.len(),
            3,
            "artefactos: {:?}",
            result
                .carved_files
                .iter()
                .map(|c| c.byte_offset)
                .collect::<Vec<_>>()
        );
        let mut found: Vec<u64> = result.carved_files.iter().map(|c| c.byte_offset).collect();
        found.sort_unstable();
        assert_eq!(found, offsets);
        for c in &result.carved_files {
            assert_eq!(c.signature_id, CarvedSignatureType::PNG);
            assert!(c.has_valid_footer);
            assert!(Path::new(&c.recovered_path).is_file());
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&out_dir);
    }

    #[test]
    fn carving_ignores_incomplete_clone_image() {
        use std::io::{Seek, SeekFrom, Write};

        let dir = std::env::temp_dir().join(format!(
            "zainder-carve-partial-src-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("directorio temporal");
        let img_path = dir.join("source.img");
        let total: u64 = 20 * 1024 * 1024;
        let offset: u64 = 18 * 1024 * 1024;
        let file = fs::File::create(&img_path).expect("crear imagen");
        file.set_len(total).expect("dimensionar imagen");
        drop(file);
        let mut png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
        png.extend_from_slice(&[0u8; 16]);
        png.extend_from_slice(&[b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
        {
            let mut f = fs::OpenOptions::new()
                .write(true)
                .open(&img_path)
                .expect("abrir imagen");
            f.seek(SeekFrom::Start(offset)).expect("buscar offset");
            f.write_all(&png).expect("escribir PNG");
            f.sync_all().expect("sincronizar");
        }

        let session = format!(
            "carve-partial-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        );
        let clone_dir = crate::util::images_dir().join(&session);
        let _ = fs::remove_dir_all(&clone_dir);
        fs::create_dir_all(&clone_dir).expect("directorio del clon");
        let clone_path = clone_dir.join("imagen_sector_guard.img");
        let clone = fs::File::create(&clone_path).expect("crear clon");
        // Clon truncado: solo 16 de los 20 MiB. Antes se usaba tal cual y el
        // PNG del MiB 18 quedaba fuera del escaneo sin ningún aviso.
        clone.set_len(16 * 1024 * 1024).expect("truncar clon");
        drop(clone);

        let device = DiskDevice {
            id: None,
            device_id: "carve-partial".to_string(),
            display_name: "carve-partial".to_string(),
            model: "test".to_string(),
            serial_number: "test".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total,
            sector_size: 512,
            total_sectors: total / 512,
            source_path: img_path.to_string_lossy().to_string(),
            is_sample_lab_image: true,
            is_read_only_verified: true,
            is_system_block_device: Some(false),
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: "prueba de clon incompleto".to_string(),
        };
        let out_dir = std::env::temp_dir().join(format!(
            "zainder-carve-partial-out-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&out_dir);
        fs::create_dir_all(&out_dir).expect("directorio de salida");
        let no_progress = |_: crate::contract::EngineProgressEvent| {};

        let result = crate::imaging::carve_unallocated_space_operation(
            &session,
            &device,
            None,
            Some(true),
            Some(out_dir.to_string_lossy().as_ref()),
            None,
            &no_progress,
        )
        .expect("carving Nivel 4");

        assert_eq!(
            result.source_kind,
            SourceKind::SourceReadOnly,
            "un clon truncado debe descartarse"
        );
        assert_eq!(result.carved_files.len(), 1);
        assert_eq!(result.carved_files[0].byte_offset, offset);

        let _ = fs::remove_dir_all(&clone_dir);
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&out_dir);
    }

    /// El carving de Nivel 4 consulta el mapa de asignación FAT32: una firma
    /// que vive en un clúster asignado a un archivo activo no debe
    /// reconstruirse, mientras que la del espacio libre sí.
    #[test]
    fn carving_skips_allocated_fat32_clusters() {
        fn png_bytes() -> Vec<u8> {
            let mut png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
            png.extend_from_slice(&[0u8; 16]);
            png.extend_from_slice(&[b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
            png
        }

        let dir = std::env::temp_dir().join(format!(
            "zainder-carve-alloc-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        let src_dir = dir.join("src");
        fs::create_dir_all(&src_dir).expect("directorio temporal");
        let img_path = src_dir.join("fat32.img");

        let part_start: u64 = 2048;
        let part_sectors: u64 = 6000;
        let total_bytes = (part_start + part_sectors) * 512;
        let mut img = vec![0u8; total_bytes as usize];

        // MBR con una partición FAT32 LBA.
        img[446 + 4] = 0x0c;
        img[446 + 8..446 + 12].copy_from_slice(&(part_start as u32).to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&(part_sectors as u32).to_le_bytes());
        img[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());

        // VBR FAT32: 512 B/sector, 8 sectores/clúster, 32 reservados, 2 FATs.
        let vbr = (part_start * 512) as usize;
        img[vbr + 11..vbr + 13].copy_from_slice(&512u16.to_le_bytes());
        img[vbr + 13] = 8;
        img[vbr + 14..vbr + 16].copy_from_slice(&32u16.to_le_bytes());
        img[vbr + 16] = 2;
        img[vbr + 36..vbr + 40].copy_from_slice(&8u32.to_le_bytes());
        img[vbr + 44..vbr + 48].copy_from_slice(&2u32.to_le_bytes()); // raíz
        img[vbr + 82..vbr + 90].copy_from_slice(b"FAT32   ");
        img[vbr + 510..vbr + 512].copy_from_slice(&0xAA55u16.to_le_bytes());

        let fat = vbr + 32 * 512;
        let set_fat = |img: &mut [u8], idx: usize, value: u32| {
            img[fat + idx * 4..fat + idx * 4 + 4].copy_from_slice(&value.to_le_bytes());
        };
        set_fat(&mut img, 0, 0x0FFF_FFF8);
        set_fat(&mut img, 1, 0x0FFF_FFFF);
        set_fat(&mut img, 2, 0x0FFF_FFFF); // raíz asignada
        set_fat(&mut img, 5, 0x0FFF_FFFF); // archivo activo: PNG asignado
                                           // Clúster 12 libre: PNG huérfano recuperable.

        let data_start = part_start + 32 + 2 * 8;
        let cluster_off = |c: u64| (data_start + (c - 2) * 8) * 512;
        let allocated_offset = cluster_off(5);
        let free_offset = cluster_off(12);
        let png = png_bytes();
        img[allocated_offset as usize..allocated_offset as usize + png.len()].copy_from_slice(&png);
        img[free_offset as usize..free_offset as usize + png.len()].copy_from_slice(&png);

        std::fs::write(&img_path, &img).unwrap();

        let device = DiskDevice {
            id: None,
            device_id: "carve-alloc".to_string(),
            display_name: "carve-alloc".to_string(),
            model: "test".to_string(),
            serial_number: "test".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total_bytes,
            sector_size: 512,
            total_sectors: total_bytes / 512,
            source_path: img_path.to_string_lossy().to_string(),
            is_sample_lab_image: true,
            is_read_only_verified: true,
            is_system_block_device: Some(false),
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: "carving sobre espacio no asignado FAT32".to_string(),
        };
        let out_dir = dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let no_progress = |_: EngineProgressEvent| {};

        let result = crate::imaging::carve_unallocated_space_operation(
            "carve-alloc",
            &device,
            None,
            Some(false),
            Some(out_dir.to_string_lossy().as_ref()),
            None,
            &no_progress,
        )
        .expect("carving Nivel 4");

        assert_eq!(
            result.carved_files.len(),
            1,
            "solo el PNG del clúster libre debe reconstruirse: {:?}",
            result
                .carved_files
                .iter()
                .map(|c| (c.byte_offset, c.signature_id))
                .collect::<Vec<_>>()
        );
        assert_eq!(result.carved_files[0].byte_offset, free_offset);
        assert_ne!(result.carved_files[0].byte_offset, allocated_offset);

        let _ = fs::remove_dir_all(&dir);
    }

    /// Igual que la regresión FAT32, pero con el bitmap de asignación exFAT:
    /// una firma en un clúster asignado no debe reconstruirse.
    #[test]
    fn carving_skips_allocated_exfat_clusters() {
        fn png_bytes() -> Vec<u8> {
            let mut png: Vec<u8> = vec![0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a];
            png.extend_from_slice(&[0u8; 16]);
            png.extend_from_slice(&[b'I', b'E', b'N', b'D', 0xae, 0x42, 0x60, 0x82]);
            png
        }

        let dir = std::env::temp_dir().join(format!(
            "zainder-carve-alloc-exfat-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let _ = fs::remove_dir_all(&dir);
        let src_dir = dir.join("src");
        fs::create_dir_all(&src_dir).expect("directorio temporal");
        let img_path = src_dir.join("exfat.img");

        let part_start: u64 = 2048;
        let part_sectors: u64 = 6000;
        let total_bytes = (part_start + part_sectors) * 512;
        let mut img = vec![0u8; total_bytes as usize];

        // MBR con una partición tipo 0x07 (NTFS/exFAT) en LBA 2048.
        img[446 + 4] = 0x07;
        img[446 + 8..446 + 12].copy_from_slice(&(part_start as u32).to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&(part_sectors as u32).to_le_bytes());
        img[510..512].copy_from_slice(&0xAA55u16.to_le_bytes());

        // VBR exFAT: 512 B/sector, 8 sectores/clúster, heap en el sector 32.
        let vbr = (part_start * 512) as usize;
        img[vbr + 3..vbr + 11].copy_from_slice(b"EXFAT   ");
        img[vbr + 80..vbr + 84].copy_from_slice(&24u32.to_le_bytes()); // FatOffset
        img[vbr + 84..vbr + 88].copy_from_slice(&8u32.to_le_bytes()); // FatLength
        img[vbr + 88..vbr + 92].copy_from_slice(&32u32.to_le_bytes()); // ClusterHeapOffset
        img[vbr + 92..vbr + 96].copy_from_slice(&700u32.to_le_bytes()); // ClusterCount
        img[vbr + 96..vbr + 100].copy_from_slice(&2u32.to_le_bytes()); // RootDirCluster
        img[vbr + 108] = 9; // 512 B/sector
        img[vbr + 109] = 3; // 8 sectores/clúster -> 4096 B
        img[vbr + 510..vbr + 512].copy_from_slice(&0xAA55u16.to_le_bytes());

        let cluster_offset = |c: u64| (part_start * 512) + 32 * 512 + (c - 2) * 4096;

        // FAT: el directorio raíz (clúster 2) termina en EOC.
        let fat = vbr + 24 * 512;
        img[fat + 2 * 4..fat + 2 * 4 + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        // Entrada Allocation Bitmap (0x81) en el directorio raíz: clúster 3.
        let root = cluster_offset(2) as usize;
        img[root] = 0x81;
        img[root + 20..root + 24].copy_from_slice(&3u32.to_le_bytes());
        let bitmap_len = 700u64.div_ceil(8);
        img[root + 24..root + 32].copy_from_slice(&bitmap_len.to_le_bytes());

        // Bitmap: clústeres 2 y 3 (metadatos) y 5 (archivo activo) asignados.
        let bitmap = cluster_offset(3) as usize;
        img[bitmap] = 0x03 | 0x08; // bits 0, 1 y 3 -> clústeres 2, 3 y 5

        let png = png_bytes();
        let allocated_offset = cluster_offset(5);
        let free_offset = cluster_offset(12);
        img[allocated_offset as usize..allocated_offset as usize + png.len()].copy_from_slice(&png);
        img[free_offset as usize..free_offset as usize + png.len()].copy_from_slice(&png);

        std::fs::write(&img_path, &img).unwrap();

        let device = DiskDevice {
            id: None,
            device_id: "carve-alloc-exfat".to_string(),
            display_name: "carve-alloc-exfat".to_string(),
            model: "test".to_string(),
            serial_number: "test".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total_bytes,
            sector_size: 512,
            total_sectors: total_bytes / 512,
            source_path: img_path.to_string_lossy().to_string(),
            is_sample_lab_image: true,
            is_read_only_verified: true,
            is_system_block_device: Some(false),
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: "carving sobre espacio no asignado exFAT".to_string(),
        };
        let out_dir = dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();
        let no_progress = |_: EngineProgressEvent| {};

        let result = crate::imaging::carve_unallocated_space_operation(
            "carve-alloc-exfat",
            &device,
            None,
            Some(false),
            Some(out_dir.to_string_lossy().as_ref()),
            None,
            &no_progress,
        )
        .expect("carving Nivel 4 exFAT");

        assert_eq!(
            result.carved_files.len(),
            1,
            "solo el PNG del clúster libre debe reconstruirse: {:?}",
            result
                .carved_files
                .iter()
                .map(|c| (c.byte_offset, c.signature_id))
                .collect::<Vec<_>>()
        );
        assert_eq!(result.carved_files[0].byte_offset, free_offset);
        assert_ne!(result.carved_files[0].byte_offset, allocated_offset);

        let _ = fs::remove_dir_all(&dir);
    }
}
