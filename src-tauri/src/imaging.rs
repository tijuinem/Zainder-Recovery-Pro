//! Puerto de server/engine/imagingAndCarving.ts.

use std::collections::{HashMap, HashSet};
use std::io::{Seek, SeekFrom, Write};

use serde::{Deserialize, Serialize};

use crate::contract::*;
use crate::error::{EngineError, EngineResult};
use crate::read_only::{ensure_path_inside_base, OpenOptions, ReadOnlyBlockDevice};
use crate::triage::{DeviceHardwareProfile, SimulatedBadZone};
use crate::util::{carved_dir, images_dir, sha256_hex, utc_now_iso};

// ---------------------------------------------------------------------------
// Tipos auxiliares (resultado de las operaciones largas, como en el TS)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ImageOperationResult {
    pub image_record: DiskImageRecord,
    pub audit_logs: Vec<AuditLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarveOperationResult {
    pub carved_files: Vec<CarvedFileEntry>,
    pub source_kind: SourceKind,
    pub audit_logs: Vec<AuditLogEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CarvedBundleResult {
    pub safe_file_name: String,
    pub destination_path: String,
    pub bytes_written: u64,
    pub sha256: String,
}

// ---------------------------------------------------------------------------
// Constantes
// ---------------------------------------------------------------------------

const MAX_CARVE_SIZE_BYTES: usize = 4 * 1024 * 1024;
const PNG_HEADER: &[u8] = &[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
const PNG_FOOTER: &[u8] = &[0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82];
const JPEG_HEADER: &[u8] = &[0xff, 0xd8, 0xff];
const JPEG_FOOTER: &[u8] = &[0xff, 0xd9];
const GIF87_HEADER: &[u8] = b"GIF87a";
const GIF89_HEADER: &[u8] = b"GIF89a";
const GIF_FOOTER: &[u8] = &[0x00, 0x3b];
const PDF_HEADER: &[u8] = b"%PDF-1.";
const PDF_FOOTER: &[u8] = b"%%EOF";
const ZIP_HEADER: &[u8] = &[0x50, 0x4b, 0x03, 0x04];
const ZIP_EOCD: &[u8] = &[0x50, 0x4b, 0x05, 0x06];
const SQLITE_HEADER: &[u8] = b"SQLite format 3\x00";
const ELF_HEADER: &[u8] = &[0x7f, 0x45, 0x4c, 0x46];

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Equivalente a `path.resolve(p)` de Node: absolutiza y normaliza sin exigir
/// que el destino exista (`canonicalize` fallaría con carpetas nuevas).
fn resolve_path(p: &str) -> String {
    std::path::absolute(p)
        .map(|pb| pb.to_string_lossy().to_string())
        .unwrap_or_else(|_| p.to_string())
}

fn assert_destination_distinct_from_source(
    target_dir: &str,
    source_path: &str,
) -> EngineResult<()> {
    let resolved_source = resolve_path(source_path);
    let source_dir = std::path::Path::new(&resolved_source)
        .parent()
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| resolved_source.clone());
    let prefix = format!("{}{}", source_dir, std::path::MAIN_SEPARATOR);
    if target_dir == resolved_source || target_dir == source_dir || target_dir.starts_with(&prefix)
    {
        return Err(EngineError::new(
            EngineErrorCode::DESTINATION_SAME_AS_SOURCE,
            "Regla de seguridad: el directorio de destino debe ser independiente al dispositivo origen.",
            true,
        ));
    }
    Ok(())
}

fn coalesce_runs(runs: Vec<SectorMapRun>) -> Vec<SectorMapRun> {
    let mut out: Vec<SectorMapRun> = Vec::new();
    for r in runs {
        if r.sector_count == 0 {
            continue;
        }
        if let Some(prev) = out.last_mut() {
            if prev.start_lba + prev.sector_count == r.start_lba
                && prev.status == r.status
                && prev.last_error == r.last_error
            {
                prev.sector_count += r.sector_count;
                prev.attempts = prev.attempts.max(r.attempts);
                continue;
            }
        }
        out.push(r);
    }
    out
}

fn count_sector_stats(runs: &[SectorMapRun]) -> (u64, u64, u64, u64) {
    let mut recovered = 0u64;
    let mut pending = 0u64;
    let mut bad = 0u64;
    let mut trim_zero = 0u64;
    for r in runs {
        match r.status {
            SectorRunStatus::RECOVERED => recovered += r.sector_count,
            SectorRunStatus::PENDING => pending += r.sector_count,
            SectorRunStatus::BAD_SECTOR => bad += r.sector_count,
            SectorRunStatus::TRIM_ZERO => trim_zero += r.sector_count,
        }
    }
    (recovered, pending, bad, trim_zero)
}

fn find_overlapping_bad_zone(
    lba_start: u64,
    sector_count: u64,
    zones: &[SimulatedBadZone],
) -> Option<&SimulatedBadZone> {
    let lba_end = lba_start + sector_count - 1;
    zones.iter().find(|z| {
        let z_end = z.start_lba + z.count - 1;
        lba_start <= z_end && lba_end >= z.start_lba
    })
}

fn is_all_zero(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0) && !buf.is_empty()
}

/// Equivalente a fullBuf.indexOf(needle, from) del TS (None si no aparece).
fn find_sub(buf: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    if needle.is_empty() || from >= buf.len() {
        return None;
    }
    if from + needle.len() > buf.len() {
        // Node todavía puede encontrar needle que empiece antes del final;
        // como needle es no vacía, desde `from` no cabe.
        return None;
    }
    buf[from..]
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn sector_run_status_str(s: &SectorRunStatus) -> &'static str {
    match s {
        SectorRunStatus::RECOVERED => "RECOVERED",
        SectorRunStatus::PENDING => "PENDING",
        SectorRunStatus::BAD_SECTOR => "BAD_SECTOR",
        SectorRunStatus::TRIM_ZERO => "TRIM_ZERO",
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Registra una entrada de auditoría en el propio dispositivo, para que quede
/// en el `auditSink` interno y se devuelva junto con OPEN_READ_ONLY y las
/// lecturas (equivalente al `auditSink: auditLogs` del motor TS).
#[allow(clippy::too_many_arguments)] // firma espejo de AuditLogEntry
fn push_audit_to_device(
    device: &mut ReadOnlyBlockDevice,
    level: i64,
    operation: &str,
    offset_lba: u64,
    length_bytes: u64,
    status: AuditStatus,
    detail: String,
) {
    device.record_audit(level, operation, offset_lba, length_bytes, status, &detail);
}

fn open_options_for(device: &DiskDevice, session_id: &str, target_label: &str) -> OpenOptions {
    OpenOptions {
        sector_size: Some(device.sector_size),
        known_size_bytes: Some(device.capacity_bytes),
        session_id: session_id.to_string(),
        target_label: target_label.to_string(),
        audit_sink_to_db: false,
    }
}

// ---------------------------------------------------------------------------
// Imaging robusto: recuperación ante errores de E/S
// ---------------------------------------------------------------------------

/// Abstracción mínima de lectura para poder probar la recuperación sin
/// hardware real. La implementación de producción es `ReadOnlyBlockDevice`.
trait ImagingSource {
    fn read_sectors_labeled(
        &mut self,
        lba: u64,
        count: u32,
        operation_label: &str,
        level: i64,
    ) -> EngineResult<Vec<u8>>;
}

impl ImagingSource for ReadOnlyBlockDevice {
    fn read_sectors_labeled(
        &mut self,
        lba: u64,
        count: u32,
        operation_label: &str,
        level: i64,
    ) -> EngineResult<Vec<u8>> {
        ReadOnlyBlockDevice::read_sectors_labeled(self, lba, count, operation_label, level)
    }
}

/// Escribe ceros sin reservar el rango completo en memoria (las zonas malas
/// pueden ser de cientos de MiB).
fn write_zero_range<W: Write + Seek>(
    out: &mut W,
    lba: u64,
    count: u64,
    sector_size: u64,
) -> EngineResult<()> {
    const ZERO_CHUNK_SECTORS: u64 = 256;
    let mut remaining = count;
    let mut cursor = lba;
    while remaining > 0 {
        let chunk = remaining.min(ZERO_CHUNK_SECTORS);
        let zeros = vec![0u8; (chunk.saturating_mul(sector_size)) as usize];
        out.seek(SeekFrom::Start(cursor.saturating_mul(sector_size)))?;
        out.write_all(&zeros)?;
        cursor += chunk;
        remaining -= chunk;
    }
    Ok(())
}

/// Lee `[lba, lba+count)` y lo escribe en la imagen. Si la lectura falla,
/// divide el rango recursivamente hasta aislar el sector malo, que se rellena
/// con ceros y se marca en el mapa. Nunca aborta por un error de E/S de un
/// único sector.
#[allow(clippy::too_many_arguments)]
fn image_range_with_recovery<S: ImagingSource, W: Write + Seek>(
    source: &mut S,
    out: &mut W,
    lba: u64,
    count: u64,
    sector_size: u64,
    operation_label: &str,
    level: i64,
    is_ssd: bool,
    runs: &mut Vec<SectorMapRun>,
) -> EngineResult<u64> {
    if count == 0 {
        return Ok(0);
    }
    let expected_bytes = count.saturating_mul(sector_size);
    let read_count = count.min(u32::MAX as u64) as u32;

    match source.read_sectors_labeled(lba, read_count, operation_label, level) {
        Ok(data) if data.len() as u64 == expected_bytes => {
            out.seek(SeekFrom::Start(lba.saturating_mul(sector_size)))?;
            out.write_all(&data)?;
            let status = if is_ssd && is_all_zero(&data) {
                SectorRunStatus::TRIM_ZERO
            } else {
                SectorRunStatus::RECOVERED
            };
            runs.push(SectorMapRun {
                start_lba: lba,
                sector_count: count,
                status,
                attempts: 1,
                last_error: None,
            });
            Ok(count)
        }
        Ok(data) if count == 1 && !data.is_empty() => {
            // Lectura parcial: conservamos lo leído y rellenamos el resto con
            // ceros. Queda como PENDING para que el Nivel 3 lo reintente.
            let mut padded = data;
            padded.resize(expected_bytes as usize, 0);
            out.seek(SeekFrom::Start(lba.saturating_mul(sector_size)))?;
            out.write_all(&padded)?;
            runs.push(SectorMapRun {
                start_lba: lba,
                sector_count: 1,
                status: SectorRunStatus::PENDING,
                attempts: 1,
                last_error: Some("Lectura incompleta del sector (rellenada con ceros)".to_string()),
            });
            Ok(0)
        }
        Ok(_) if count == 1 => {
            write_zero_range(out, lba, 1, sector_size)?;
            runs.push(SectorMapRun {
                start_lba: lba,
                sector_count: 1,
                status: SectorRunStatus::BAD_SECTOR,
                attempts: 1,
                last_error: Some("El dispositivo devolvió 0 bytes para el sector".to_string()),
            });
            Ok(0)
        }
        Ok(_) => split_and_recover(
            source,
            out,
            lba,
            count,
            sector_size,
            operation_label,
            level,
            is_ssd,
            runs,
        ),
        Err(err) => {
            if err.is_device_gone() {
                // El origen desapareció: abortar en vez de rellenar el resto
                // de la imagen con ceros y aparentar una copia completa.
                return Err(err);
            }
            if count == 1 {
                write_zero_range(out, lba, 1, sector_size)?;
                runs.push(SectorMapRun {
                    start_lba: lba,
                    sector_count: 1,
                    status: SectorRunStatus::BAD_SECTOR,
                    attempts: 1,
                    last_error: Some(err.message),
                });
                Ok(0)
            } else {
                split_and_recover(
                    source,
                    out,
                    lba,
                    count,
                    sector_size,
                    operation_label,
                    level,
                    is_ssd,
                    runs,
                )
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn split_and_recover<S: ImagingSource, W: Write + Seek>(
    source: &mut S,
    out: &mut W,
    lba: u64,
    count: u64,
    sector_size: u64,
    operation_label: &str,
    level: i64,
    is_ssd: bool,
    runs: &mut Vec<SectorMapRun>,
) -> EngineResult<u64> {
    let left = (count / 2).max(1);
    let right = count - left;
    let mut recovered = image_range_with_recovery(
        source,
        out,
        lba,
        left,
        sector_size,
        operation_label,
        level,
        is_ssd,
        runs,
    )?;
    if right > 0 {
        recovered += image_range_with_recovery(
            source,
            out,
            lba + left,
            right,
            sector_size,
            operation_label,
            level,
            is_ssd,
            runs,
        )?;
    }
    Ok(recovered)
}

/// Copia un bloque respetando las zonas malas simuladas de los perfiles de
/// laboratorio. Las zonas se rellenan con ceros y el resto se lee con
/// recuperación real.
#[allow(clippy::too_many_arguments)]
fn image_block_with_zones<S: ImagingSource, W: Write + Seek>(
    source: &mut S,
    out: &mut W,
    lba: u64,
    count: u64,
    sector_size: u64,
    operation_label: &str,
    level: i64,
    is_ssd: bool,
    zones: &[SimulatedBadZone],
    runs: &mut Vec<SectorMapRun>,
) -> EngineResult<u64> {
    let block_end = lba + count;
    let mut cursor = lba;
    let mut recovered = 0u64;

    while cursor < block_end {
        if let Some(zone) = find_overlapping_bad_zone(cursor, 1, zones) {
            let zone_end = (zone.start_lba + zone.count).min(block_end);
            let segment = zone_end.saturating_sub(cursor).max(1);
            write_zero_range(out, cursor, segment, sector_size)?;
            let status = if zone.recoverable_on_retry {
                SectorRunStatus::PENDING
            } else {
                SectorRunStatus::BAD_SECTOR
            };
            runs.push(SectorMapRun {
                start_lba: cursor,
                sector_count: segment,
                status,
                attempts: 1,
                last_error: Some(zone.reason.clone()),
            });
            cursor += segment;
        } else {
            let next_zone = zones
                .iter()
                .filter(|z| z.start_lba > cursor && z.start_lba < block_end)
                .map(|z| z.start_lba)
                .min()
                .unwrap_or(block_end);
            let segment = next_zone - cursor;
            recovered += image_range_with_recovery(
                source,
                out,
                cursor,
                segment,
                sector_size,
                operation_label,
                level,
                is_ssd,
                runs,
            )?;
            cursor = next_zone;
        }
    }
    Ok(recovered)
}

/// Sectores cubiertos por un prefijo contiguo de runs (para reanudar).
fn compute_covered_sectors(runs: &[SectorMapRun], total_sectors: u64) -> u64 {
    let mut covered = 0u64;
    for run in runs {
        if run.sector_count == 0 {
            continue;
        }
        if run.start_lba > covered {
            break;
        }
        let end = (run.start_lba + run.sector_count).min(total_sectors);
        if end > covered {
            covered = end;
        }
        if covered >= total_sectors {
            return total_sectors;
        }
    }
    covered
}

/// Devuelve los runs recortados a `covered` sectores, listos para reanudar sin
/// dejar huecos ni solapamientos.
fn runs_covering_prefix(runs: &[SectorMapRun], covered: u64) -> Vec<SectorMapRun> {
    let mut out = Vec::new();
    let mut cursor = 0u64;
    for run in runs {
        if cursor >= covered {
            break;
        }
        if run.start_lba != cursor || run.sector_count == 0 {
            if run.start_lba > cursor {
                break;
            }
            continue;
        }
        let take = run.sector_count.min(covered - cursor);
        if take > 0 {
            let mut trimmed = run.clone();
            trimmed.sector_count = take;
            out.push(trimmed);
            cursor += take;
        }
    }
    out
}

/// Identidad estable del origen para no reanudar un mapa sobre otro disco.
pub(crate) fn device_fingerprint(device: &DiskDevice) -> String {
    let interface = match device.interface_type {
        DeviceInterfaceType::Nvme => "NVME",
        DeviceInterfaceType::SataHdd => "SATA_HDD",
        DeviceInterfaceType::SataSsd => "SATA_SSD",
        DeviceInterfaceType::UsbFlash => "USB_FLASH",
        DeviceInterfaceType::SdCard => "SD_CARD",
        DeviceInterfaceType::RawImage => "RAW_IMAGE",
    };
    format!(
        "{}|{}|{}|{}|{}",
        device.model.trim(),
        device.serial_number.trim(),
        device.capacity_bytes,
        device.sector_size,
        interface
    )
}

/// Aborta si el mapa de reanudación no corresponde al dispositivo actual.
/// Es preferible negarse a reanudar antes que aplicar runs de otro disco o
/// sobrescribir una imagen existente con datos de un origen distinto.
fn ensure_record_matches_device(
    record: &DiskImageRecord,
    device: &DiskDevice,
    total_sectors: u64,
    sector_size: u64,
) -> EngineResult<()> {
    if record.total_sectors != total_sectors || record.sector_size != sector_size {
        return Err(EngineError::new(
            EngineErrorCode::BOUNDS_EXCEEDED,
            format!(
                "El mapa existente corresponde a {} sectores de {} B, pero el origen actual tiene {} de {} B. No se sobrescribe la imagen.",
                record.total_sectors, record.sector_size, total_sectors, sector_size
            ),
            false,
        ));
    }
    if let Some(fingerprint) = &record.source_fingerprint {
        if fingerprint != &device_fingerprint(device) {
            return Err(EngineError::new(
                EngineErrorCode::DEVICE_NOT_FOUND,
                "El mapa de reanudación pertenece a otro dispositivo. Conecta el disco original o crea una sesión nueva."
                    .to_string(),
                false,
            ));
        }
    }
    Ok(())
}

/// Espera creciente y acotada entre reintentos de un mismo sector. Da tiempo
/// al disco a recuperarse de un timeout sin bloquear la operación demasiado.
fn retry_backoff(attempt: u32) {
    const BASE_MS: u64 = 20;
    const MAX_MS: u64 = 250;
    let delay = BASE_MS.saturating_mul(1u64 << attempt.min(4)).min(MAX_MS);
    std::thread::sleep(std::time::Duration::from_millis(delay));
}

/// Tiempo máximo que se dedica a un único sector antes de declararlo
/// irrecuperable. Evita que un sector con timeouts repetidos cuelgue la pasada
/// profunda durante horas: si el primer intento ya agotó el presupuesto (un
/// timeout del driver puede tardar decenas de segundos), no se reintenta más.
const SECTOR_RETRY_BUDGET_MS: u128 = 30_000;

fn sector_budget_exhausted(started: std::time::Instant) -> bool {
    started.elapsed().as_millis() >= SECTOR_RETRY_BUDGET_MS
}

/// Espacio libre disponible en el volumen que contiene `path`, si el sistema
/// puede determinarlo.
#[cfg(windows)]
fn available_bytes_for_path(path: &std::path::Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetVolumePathNameW};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut volume = [0u16; 260];
    let ok = unsafe { GetVolumePathNameW(wide.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) };
    if ok == 0 {
        return None;
    }
    let mut free_to_caller: u64 = 0;
    let mut total: u64 = 0;
    let mut total_free: u64 = 0;
    let ok = unsafe {
        GetDiskFreeSpaceExW(
            volume.as_ptr(),
            &mut free_to_caller,
            &mut total,
            &mut total_free,
        )
    };
    if ok == 0 {
        None
    } else {
        Some(free_to_caller)
    }
}

#[cfg(not(windows))]
fn available_bytes_for_path(_path: &std::path::Path) -> Option<u64> {
    None
}

fn format_gib(bytes: u64) -> String {
    format!("{:.2} GiB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
}

/// Nombre del sistema de archivos del volumen que contiene `path`
/// (p. ej. "NTFS", "FAT32", "exFAT"), si Windows lo puede determinar.
#[cfg(windows)]
fn filesystem_name_for_path(path: &std::path::Path) -> Option<String> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{GetVolumeInformationW, GetVolumePathNameW};

    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let mut volume = [0u16; 260];
    if unsafe { GetVolumePathNameW(wide.as_ptr(), volume.as_mut_ptr(), volume.len() as u32) } == 0 {
        return None;
    }
    let mut volume_name = [0u16; 64];
    let mut fs_name = [0u16; 64];
    let mut serial: u32 = 0;
    let mut max_component: u32 = 0;
    let mut flags: u32 = 0;
    let ok = unsafe {
        GetVolumeInformationW(
            volume.as_ptr(),
            volume_name.as_mut_ptr(),
            volume_name.len() as u32,
            &mut serial,
            &mut max_component,
            &mut flags,
            fs_name.as_mut_ptr(),
            fs_name.len() as u32,
        )
    };
    if ok == 0 {
        return None;
    }
    let len = fs_name
        .iter()
        .position(|&c| c == 0)
        .unwrap_or(fs_name.len());
    Some(String::from_utf16_lossy(&fs_name[..len]))
}

#[cfg(not(windows))]
fn filesystem_name_for_path(_path: &std::path::Path) -> Option<String> {
    None
}

/// Tamaño máximo de un archivo individual según el sistema de archivos.
/// `None` significa que no hay un límite práctico relevante.
fn max_single_file_bytes(filesystem: &str) -> Option<u64> {
    match filesystem.trim().to_ascii_uppercase().as_str() {
        // FAT32: el campo de tamaño es de 32 bits → 4 GiB - 1.
        "FAT32" => Some(4_294_967_295),
        // FAT/FAT16: Microsoft documenta 2 GiB - 1 como máximo de archivo.
        "FAT" | "FAT16" => Some(2_147_483_647),
        _ => None,
    }
}

/// Aborta si el sistema de archivos del destino no admite una imagen de
/// `total_image_bytes` como archivo único (típico en FAT32 con > 4 GiB).
fn ensure_destination_supports_image_size(
    target_dir: &std::path::Path,
    total_image_bytes: u64,
) -> EngineResult<()> {
    if let Some(filesystem) = filesystem_name_for_path(target_dir) {
        if let Some(limit) = max_single_file_bytes(&filesystem) {
            if total_image_bytes > limit {
                return Err(EngineError::new(
                    EngineErrorCode::BOUNDS_EXCEEDED,
                    format!(
                        "El destino usa {} y no admite archivos de más de {}. La imagen ocupa {}. Elige un destino NTFS/exFAT o divide la imagen.",
                        filesystem,
                        format_gib(limit),
                        format_gib(total_image_bytes)
                    ),
                    false,
                ));
            }
        }
    }
    Ok(())
}

/// Evita empezar (o reanudar) una imagen que no cabe en el destino. Fallar
/// ahora es mejor que hacerlo a mitad de una copia de horas.
fn ensure_destination_capacity(
    target_dir: &std::path::Path,
    required_bytes: u64,
) -> EngineResult<()> {
    if let Some(free) = available_bytes_for_path(target_dir) {
        // Margen del 2 % para mapa, auditoría y redondeos del sistema de archivos.
        let needed = required_bytes.saturating_add(required_bytes / 50);
        if free < needed {
            return Err(EngineError::new(
                EngineErrorCode::BOUNDS_EXCEEDED,
                format!(
                    "Espacio insuficiente en el destino: se necesitan ~{} y solo hay {} disponibles.",
                    format_gib(needed),
                    format_gib(free)
                ),
                false,
            ));
        }
    }
    Ok(())
}

/// Persiste el mapa de forma atómica (tmp + replace) para que un corte a mitad
/// de la escritura no deje un JSON truncado e irrecuperable.
fn write_map_atomic(path: &str, record: &DiskImageRecord) -> EngineResult<()> {
    use std::io::Write;
    let json = serde_json::to_string_pretty(record)?;
    let tmp = format!("{path}.tmp");
    // Escribe y sincroniza el temporal antes de reemplazar: así el mapa nuevo
    // está íntegro en disco incluso si el sistema cae justo tras el rename.
    {
        let mut file = std::fs::File::create(&tmp)?;
        file.write_all(json.as_bytes())?;
        file.sync_all()?;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
        };
        let to_wide =
            |value: &str| -> Vec<u16> { value.encode_utf16().chain(std::iter::once(0)).collect() };
        let from = to_wide(&tmp);
        let to = to_wide(path);
        let ok = unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        };
        if ok == 0 {
            let _ = std::fs::remove_file(path);
            std::fs::rename(&tmp, path)?;
        }
    }
    #[cfg(not(windows))]
    {
        std::fs::rename(&tmp, path)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn make_image_record(
    session_id: &str,
    device: &DiskDevice,
    image_path: &str,
    image_file_name: &str,
    map_file_name: &str,
    total_sectors: u64,
    sector_size: u64,
    block_size_sectors: u64,
    mode: ImageMode,
    passes_completed: Vec<String>,
    runs: Vec<SectorMapRun>,
    source_sha256: String,
    image_sha256: String,
    duration_ms: u64,
    created_at: &str,
) -> DiskImageRecord {
    let (recovered, pending, bad, trim_zero) = count_sector_stats(&runs);
    let now = utc_now_iso();
    DiskImageRecord {
        session_id: session_id.to_string(),
        mode,
        source_device_id: device.device_id.clone(),
        source_fingerprint: Some(device_fingerprint(device)),
        image_path: image_path.to_string(),
        image_file_name: image_file_name.to_string(),
        map_file_name: map_file_name.to_string(),
        total_sectors,
        sector_size,
        block_size_sectors,
        recovered_sectors: recovered,
        pending_sectors: pending,
        bad_sectors: bad,
        trim_zero_sectors: trim_zero,
        passes_completed,
        sha256_match: !image_sha256.is_empty() && image_sha256 == source_sha256,
        source_sha256,
        image_sha256,
        duration_ms,
        created_at: created_at.to_string(),
        updated_at: now,
        image_download_url: format!(
            "/api/images/{}/{}",
            urlencode(session_id),
            urlencode(image_file_name)
        ),
        map_download_url: format!(
            "/api/images/{}/{}",
            urlencode(session_id),
            urlencode(map_file_name)
        ),
        runs,
    }
}

// ---------------------------------------------------------------------------
// acquireFastImageOperation
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn acquire_fast_image_operation(
    session_id: &str,
    device: &DiskDevice,
    profile: Option<&DeviceHardwareProfile>,
    block_size_sectors: Option<u32>,
    custom_output_dir: Option<&str>,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(EngineProgressEvent),
) -> EngineResult<ImageOperationResult> {
    let start_ms = now_ms();
    let block_size_sectors = block_size_sectors.unwrap_or(64).clamp(8, 256) as u64;
    let target_dir = match custom_output_dir {
        Some(dir) => resolve_path(dir),
        None => {
            let base = images_dir();
            ensure_path_inside_base(
                &base.to_string_lossy(),
                &base.join(session_id).to_string_lossy(),
            )?
        }
    };

    assert_destination_distinct_from_source(&target_dir, &device.source_path)?;
    std::fs::create_dir_all(&target_dir)?;

    let image_file_name = "imagen_sector_guard.img";
    let map_file_name = "imagen_sector_guard.map.json";
    let image_path = ensure_path_inside_base(
        &target_dir,
        &std::path::Path::new(&target_dir)
            .join(image_file_name)
            .to_string_lossy(),
    )?;
    let map_path = ensure_path_inside_base(
        &target_dir,
        &std::path::Path::new(&target_dir)
            .join(map_file_name)
            .to_string_lossy(),
    )?;

    let mut block_device = ReadOnlyBlockDevice::open(
        &device.source_path,
        &open_options_for(device, session_id, &device.display_name),
    )?;

    let bad_zones: &[SimulatedBadZone] = profile
        .and_then(|p| p.simulated_bad_sectors.as_deref())
        .unwrap_or(&[]);
    let is_ssd = device.interface_type == DeviceInterfaceType::Nvme
        || device.interface_type == DeviceInterfaceType::SataSsd
        || profile
            .map(|p| p.smart.trim_enabled_likely)
            .unwrap_or(false);

    let total_sectors = block_device.total_sectors;
    let sector_size = device.sector_size;

    // Hash parcial del origen (primeros 64 MiB) fijado una sola vez.
    let source_sha256 = match &device.source_sha256 {
        Some(sha) => sha.clone(),
        None => {
            crate::read_only::compute_baseline_sha256(&device.source_path, device.capacity_bytes)?
        }
    };

    // Reanudación: si existe un mapa con runs contiguos desde 0 y la imagen
    // contiene esos bytes, continuamos desde el primer sector no cubierto.
    let existing_record =
        if std::path::Path::new(&map_path).exists() && std::path::Path::new(&image_path).exists() {
            std::fs::read_to_string(&map_path)
                .ok()
                .and_then(|raw| serde_json::from_str::<DiskImageRecord>(&raw).ok())
        } else {
            None
        };
    if let Some(record) = &existing_record {
        // Nunca reanudar sobre otro disco ni sobrescribir una imagen ajena.
        ensure_record_matches_device(record, device, total_sectors, sector_size)?;
    }
    let created_at = existing_record
        .as_ref()
        .map(|r| r.created_at.clone())
        .unwrap_or_else(utc_now_iso);
    let base_duration = existing_record.as_ref().map(|r| r.duration_ms).unwrap_or(0);
    let mut raw_runs: Vec<SectorMapRun> = Vec::new();
    let mut resume_from = 0u64;
    if let Some(record) = &existing_record {
        if record.total_sectors == total_sectors && record.sector_size == sector_size {
            let image_len = std::fs::metadata(&image_path)
                .map(|metadata| metadata.len())
                .unwrap_or(0);
            let covered =
                compute_covered_sectors(&record.runs, total_sectors).min(image_len / sector_size);
            if covered > 0 {
                raw_runs = runs_covering_prefix(&record.runs, covered);
                resume_from = covered;
            }
        }
    }

    // Conserva el modo más profundo ya completado y sus pasadas.
    let mode = existing_record
        .as_ref()
        .map(|r| r.mode)
        .unwrap_or(ImageMode::Level2Fast);
    let mut passes = existing_record
        .as_ref()
        .map(|r| r.passes_completed.clone())
        .unwrap_or_default();
    if !passes.iter().any(|p| p == "FAST_FORWARD") {
        passes.push("FAST_FORWARD".to_string());
    }

    // Preflight de espacio: solo lo que falta por escribir.
    let remaining_bytes = total_sectors
        .saturating_sub(resume_from)
        .saturating_mul(sector_size);
    ensure_destination_capacity(std::path::Path::new(&target_dir), remaining_bytes)?;
    // Preflight de sistema de archivos: FAT32 no admite archivos > 4 GiB.
    ensure_destination_supports_image_size(
        std::path::Path::new(&target_dir),
        total_sectors.saturating_mul(sector_size),
    )?;

    let out_file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(resume_from == 0)
        .open(&image_path)?;
    // Escritura posicional (seek + write), igual que fs.writeSync(outFd, ..., byteOffset).
    let mut out_writer = out_file;
    if resume_from > 0 {
        // Descarta bytes parciales más allá del último run confirmado.
        out_writer.set_len(resume_from.saturating_mul(sector_size))?;
    }

    let mut lba: u64 = resume_from;
    let mut last_emit_pct: i64 = -10;
    let mut last_map_bytes = resume_from.saturating_mul(sector_size);
    const MAP_FLUSH_BYTES: u64 = 256 * 1024 * 1024;

    while lba < total_sectors {
        if let Some(cancel) = is_cancelled {
            if cancel() {
                // Persistimos el progreso antes de cancelar para poder reanudar.
                let partial = make_image_record(
                    session_id,
                    device,
                    &image_path,
                    image_file_name,
                    map_file_name,
                    total_sectors,
                    sector_size,
                    block_size_sectors,
                    mode,
                    passes.clone(),
                    coalesce_runs(raw_runs.clone()),
                    source_sha256.clone(),
                    String::new(),
                    base_duration + now_ms().saturating_sub(start_ms),
                    &created_at,
                );
                // Asegura que los bytes ya escritos están en disco antes de
                // dar por válido el mapa: si no, al reanudar faltarían datos.
                out_writer.flush()?;
                out_writer.sync_data()?;
                write_map_atomic(&map_path, &partial)?;
                return Err(EngineError::new(
                    EngineErrorCode::CANCELLED,
                    "Creación de imagen rápida cancelada por el usuario.",
                    true,
                ));
            }
        }

        let count = block_size_sectors.min(total_sectors - lba);
        let runs_before = raw_runs.len();

        if bad_zones.is_empty() {
            image_range_with_recovery(
                &mut block_device,
                &mut out_writer,
                lba,
                count,
                sector_size,
                "FAST_IMAGE_READ",
                2,
                is_ssd,
                &mut raw_runs,
            )?;
        } else {
            image_block_with_zones(
                &mut block_device,
                &mut out_writer,
                lba,
                count,
                sector_size,
                "FAST_IMAGE_READ",
                2,
                is_ssd,
                bad_zones,
                &mut raw_runs,
            )?;
            for run in &raw_runs[runs_before..] {
                if matches!(
                    run.status,
                    SectorRunStatus::PENDING | SectorRunStatus::BAD_SECTOR
                ) {
                    if let Some(reason) = &run.last_error {
                        push_audit_to_device(
                            &mut block_device,
                            2,
                            "FAST_IMAGE_SKIP_ZONE",
                            run.start_lba,
                            run.sector_count.saturating_mul(sector_size),
                            AuditStatus::Warn,
                            format!(
                                "Bloque LBA {}..{} omitido en pasada rápida Nivel 2 ({}): {}",
                                run.start_lba,
                                run.start_lba + run.sector_count - 1,
                                sector_run_status_str(&run.status),
                                reason
                            ),
                        );
                    }
                }
            }
        }

        lba += count;
        let processed_bytes = lba.saturating_mul(sector_size);

        // Persistencia incremental del mapa para poder reanudar tras un corte.
        if processed_bytes.saturating_sub(last_map_bytes) >= MAP_FLUSH_BYTES {
            out_writer.flush()?;
            out_writer.sync_data()?;
            let partial = make_image_record(
                session_id,
                device,
                &image_path,
                image_file_name,
                map_file_name,
                total_sectors,
                sector_size,
                block_size_sectors,
                mode,
                passes.clone(),
                coalesce_runs(raw_runs.clone()),
                source_sha256.clone(),
                String::new(),
                base_duration + now_ms().saturating_sub(start_ms),
                &created_at,
            );
            write_map_atomic(&map_path, &partial)?;
            last_map_bytes = processed_bytes;
        }

        let pct = (((lba as f64) / (total_sectors.max(1) as f64)) * 90.0)
            .round()
            .min(95.0) as i64;
        if pct - last_emit_pct >= 10 {
            last_emit_pct = pct;
            on_progress(EngineProgressEvent {
                operation_id: format!("img-fast-{session_id}"),
                session_id: session_id.to_string(),
                level: 2,
                stage: "FAST_FORWARD".to_string(),
                percent: pct,
                bytes_processed: processed_bytes,
                current_lba: lba,
                message: format!(
                    "Nivel 2 · Copiando LBA {}/{} en modo solo lectura...",
                    lba, total_sectors
                ),
                timestamp: utc_now_iso(),
            });
        }
    }
    out_writer.flush()?;
    out_writer.sync_data()?;
    drop(out_writer);

    let runs = coalesce_runs(raw_runs);
    let (recovered_sectors, pending_sectors, bad_sectors, trim_zero_sectors) =
        count_sector_stats(&runs);
    let image_sha256 =
        crate::read_only::compute_baseline_sha256(&image_path, device.capacity_bytes)?;
    let now = utc_now_iso();

    let record = make_image_record(
        session_id,
        device,
        &image_path,
        image_file_name,
        map_file_name,
        total_sectors,
        sector_size,
        block_size_sectors,
        mode,
        passes,
        runs,
        source_sha256,
        image_sha256.clone(),
        base_duration + now_ms().saturating_sub(start_ms),
        &created_at,
    );

    write_map_atomic(&map_path, &record)?;

    push_audit_to_device(
        &mut block_device,
        2,
        "EXPORT_SECTOR_IMAGE",
        0,
        device.capacity_bytes,
        if pending_sectors + bad_sectors > 0 {
            AuditStatus::Warn
        } else {
            AuditStatus::Ok
        },
        format!(
            "Imagen Nivel 2 generada ({}/{} sectores ok, {} pendientes, {} malos). SHA-256 imagen={}...",
            recovered_sectors + trim_zero_sectors,
            record.total_sectors,
            pending_sectors,
            bad_sectors,
            &image_sha256[..image_sha256.len().min(12)]
        ),
    );

    // Igual que el `auditSink: auditLogs` del TS: se devuelven TODAS las
    // entradas internas (OPEN_READ_ONLY, lecturas FAST_IMAGE_READ, omisiones y
    // exportación) en orden cronológico.
    let audit_logs = block_device.drain_audit_logs();
    drop(block_device);

    on_progress(EngineProgressEvent {
        operation_id: format!("img-fast-{session_id}"),
        session_id: session_id.to_string(),
        level: 2,
        stage: "FAST_IMAGE_DONE".to_string(),
        percent: 100,
        bytes_processed: device.capacity_bytes,
        current_lba: record.total_sectors,
        message: "Imagen rápida Nivel 2 y mapa sectorial completados.".to_string(),
        timestamp: now,
    });

    Ok(ImageOperationResult {
        image_record: record,
        audit_logs,
    })
}

// ---------------------------------------------------------------------------
// deepRetryImageOperation
// ---------------------------------------------------------------------------

#[allow(clippy::too_many_arguments)]
pub fn deep_retry_image_operation(
    session_id: &str,
    device: &DiskDevice,
    profile: Option<&DeviceHardwareProfile>,
    max_retries: Option<u32>,
    split_pass: Option<bool>,
    reverse_pass: Option<bool>,
    custom_output_dir: Option<&str>,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(EngineProgressEvent),
) -> EngineResult<ImageOperationResult> {
    let start_ms = now_ms();
    let max_retries = max_retries.unwrap_or(3).clamp(1, 5);
    let use_split = split_pass.unwrap_or(true); // options?.splitPass !== false
    let use_reverse = reverse_pass.unwrap_or(true); // options?.reversePass !== false

    let images_base = images_dir();
    let target_dir = match custom_output_dir {
        Some(dir) => resolve_path(dir),
        None => ensure_path_inside_base(
            &images_base.to_string_lossy(),
            &images_base.join(session_id).to_string_lossy(),
        )?,
    };

    assert_destination_distinct_from_source(&target_dir, &device.source_path)?;
    let map_path = std::path::Path::new(&target_dir)
        .join("imagen_sector_guard.map.json")
        .to_string_lossy()
        .to_string();
    let image_path = std::path::Path::new(&target_dir)
        .join("imagen_sector_guard.img")
        .to_string_lossy()
        .to_string();

    let mut audit_logs: Vec<AuditLogEntry> = Vec::new();
    let map_exists = std::path::Path::new(&map_path).exists();
    let mut needs_fast = true;
    if map_exists {
        if let Ok(raw) = std::fs::read_to_string(&map_path) {
            if let Ok(record) = serde_json::from_str::<DiskImageRecord>(&raw) {
                let map_covered = compute_covered_sectors(&record.runs, record.total_sectors);
                // El mapa puede afirmar cobertura completa mientras el archivo
                // real está truncado (p. ej. pérdida externa del archivo). En
                // ese caso hay que completar el clon antes de refinar; de lo
                // contrario el Nivel 3 trabajaría sobre datos ausentes.
                let image_sectors = std::fs::metadata(&image_path)
                    .map(|m| m.len() / record.sector_size.max(1))
                    .unwrap_or(0);
                needs_fast =
                    map_covered < record.total_sectors || image_sectors < record.total_sectors;
            }
        }
    }

    // El Nivel 3 nunca trabaja sobre una imagen incompleta: primero termina
    // (o reanuda) la imagen rápida.
    let base_record = if needs_fast {
        let fast = acquire_fast_image_operation(
            session_id,
            device,
            profile,
            None,
            Some(&target_dir),
            is_cancelled,
            on_progress,
        )?;
        audit_logs = fast.audit_logs;
        fast.image_record
    } else {
        let raw = std::fs::read_to_string(&map_path)?;
        serde_json::from_str::<DiskImageRecord>(&raw)
            .map_err(|e| EngineError::internal(format!("Error de JSON: {e}")))?
    };
    // El mapa pudo crearse en otra sesión/dispositivo: no refinar una imagen
    // que no pertenece al origen conectado.
    ensure_record_matches_device(
        &base_record,
        device,
        base_record.total_sectors,
        base_record.sector_size,
    )?;

    let bad_zones: &[SimulatedBadZone] = profile
        .and_then(|p| p.simulated_bad_sectors.as_deref())
        .unwrap_or(&[]);
    let is_ssd = device.interface_type == DeviceInterfaceType::Nvme
        || device.interface_type == DeviceInterfaceType::SataSsd
        || profile
            .map(|p| p.smart.trim_enabled_likely)
            .unwrap_or(false);
    let created_at = base_record.created_at.clone();

    let mut block_device = ReadOnlyBlockDevice::open(
        &device.source_path,
        &open_options_for(device, session_id, &device.display_name),
    )?;
    let sector_size = device.sector_size;

    let mut clone_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&base_record.image_path)?;

    let mut refined_runs: Vec<SectorMapRun> = Vec::new();
    let mut recovered_in_deep: u64 = 0;

    let target_runs = base_record.runs.clone();
    for (i, run) in target_runs.iter().enumerate() {
        if let Some(cancel) = is_cancelled {
            if cancel() {
                return Err(EngineError::new(
                    EngineErrorCode::CANCELLED,
                    "Pasada profunda Nivel 3 cancelada por el usuario.",
                    true,
                ));
            }
        }

        if run.status == SectorRunStatus::RECOVERED || run.status == SectorRunStatus::TRIM_ZERO {
            refined_runs.push(run.clone());
            continue;
        }

        on_progress(EngineProgressEvent {
            operation_id: format!("img-deep-{session_id}"),
            session_id: session_id.to_string(),
            level: 3,
            stage: if use_reverse {
                "REVERSE_SPLIT_RETRY".to_string()
            } else {
                "SPLIT_RETRY".to_string()
            },
            percent: (30.0 + (i as f64 / target_runs.len().max(1) as f64) * 60.0).round() as i64,
            bytes_processed: run.start_lba * sector_size,
            current_lba: run.start_lba,
            message: format!(
                "Nivel 3 · Refinando zona LBA {}..{} ({}{})...",
                run.start_lba,
                run.start_lba + run.sector_count - 1,
                if use_split { "Split" } else { "Secuencial" },
                if use_reverse {
                    " + Lectura inversa"
                } else {
                    ""
                }
            ),
            timestamp: utc_now_iso(),
        });

        let mut run_results: Vec<SectorMapRun> = Vec::new();

        if use_split && bad_zones.is_empty() && run.sector_count > 1 {
            // Intento de rango completo con división recursiva y, después,
            // reintento real por sector de lo que siga fallando.
            let mut split_runs: Vec<SectorMapRun> = Vec::new();
            image_range_with_recovery(
                &mut block_device,
                &mut clone_file,
                run.start_lba,
                run.sector_count,
                sector_size,
                "DEEP_IMAGE_SPLIT",
                3,
                is_ssd,
                &mut split_runs,
            )?;

            let mut final_by_lba: HashMap<u64, SectorMapRun> = HashMap::new();
            let mut failed: Vec<(u64, Option<String>, u32)> = Vec::new();
            for slice in &split_runs {
                if matches!(
                    slice.status,
                    SectorRunStatus::PENDING | SectorRunStatus::BAD_SECTOR
                ) {
                    for sec in slice.start_lba..slice.start_lba + slice.sector_count {
                        failed.push((sec, slice.last_error.clone(), slice.attempts));
                    }
                } else {
                    for sec in slice.start_lba..slice.start_lba + slice.sector_count {
                        final_by_lba.insert(
                            sec,
                            SectorMapRun {
                                start_lba: sec,
                                sector_count: 1,
                                status: slice.status,
                                attempts: slice.attempts,
                                last_error: slice.last_error.clone(),
                            },
                        );
                    }
                }
            }
            if use_reverse {
                failed.reverse();
            }

            for (sec_lba, initial_error, base_attempts) in failed {
                if let Some(cancel) = is_cancelled {
                    if cancel() {
                        return Err(EngineError::new(
                            EngineErrorCode::CANCELLED,
                            "Pasada profunda Nivel 3 cancelada por el usuario.",
                            true,
                        ));
                    }
                }
                let mut last_error = initial_error;
                let mut recovered = false;
                let sector_started = std::time::Instant::now();
                let mut attempts_done: u32 = 0;
                for attempt in 0..max_retries {
                    if attempt > 0 {
                        if sector_budget_exhausted(sector_started) {
                            break;
                        }
                        retry_backoff(attempt);
                    }
                    attempts_done = attempt + 1;
                    match block_device.read_sectors_labeled(sec_lba, 1, "DEEP_IMAGE_RETRY", 3) {
                        Ok(data) if data.len() as u64 == sector_size => {
                            clone_file.seek(SeekFrom::Start(sec_lba * sector_size))?;
                            clone_file.write_all(&data)?;
                            recovered_in_deep += 1;
                            final_by_lba.insert(
                                sec_lba,
                                SectorMapRun {
                                    start_lba: sec_lba,
                                    sector_count: 1,
                                    status: SectorRunStatus::RECOVERED,
                                    attempts: base_attempts + attempt + 1,
                                    last_error: None,
                                },
                            );
                            recovered = true;
                            break;
                        }
                        Ok(_) => {
                            last_error =
                                Some("Lectura incompleta en reintento profundo".to_string());
                        }
                        Err(err) => {
                            if err.is_device_gone() {
                                return Err(err);
                            }
                            last_error = Some(err.message);
                        }
                    }
                }
                if !recovered {
                    let attempts_used = attempts_done.max(1);
                    final_by_lba.insert(
                        sec_lba,
                        SectorMapRun {
                            start_lba: sec_lba,
                            sector_count: 1,
                            status: SectorRunStatus::BAD_SECTOR,
                            attempts: base_attempts + attempts_used,
                            last_error,
                        },
                    );
                    push_audit_to_device(
                        &mut block_device,
                        3,
                        "DEEP_IMAGE_SECTOR_FAIL",
                        sec_lba,
                        sector_size,
                        AuditStatus::Warn,
                        format!(
                            "Sector LBA {} irrecuperable tras {} reintentos (o límite de tiempo por sector).",
                            sec_lba, attempts_used
                        ),
                    );
                }
            }

            for sec in run.start_lba..run.start_lba + run.sector_count {
                if let Some(result) = final_by_lba.remove(&sec) {
                    run_results.push(result);
                }
            }
        } else {
            // Ruta con zonas simuladas o split desactivado: sector a sector con
            // reintentos reales.
            let sector_indexes: Vec<u64> =
                (run.start_lba..run.start_lba + run.sector_count).collect();
            let ordered_sectors: Vec<u64> = if use_reverse {
                sector_indexes.iter().rev().cloned().collect()
            } else {
                sector_indexes.clone()
            };
            let mut per_sector_results: HashMap<u64, SectorMapRun> = HashMap::new();

            for &sec_lba in &ordered_sectors {
                if let Some(cancel) = is_cancelled {
                    if cancel() {
                        return Err(EngineError::new(
                            EngineErrorCode::CANCELLED,
                            "Pasada profunda Nivel 3 cancelada por el usuario.",
                            true,
                        ));
                    }
                }

                let bad_hit = find_overlapping_bad_zone(sec_lba, 1, bad_zones);
                if let Some(bh) = bad_hit {
                    if !bh.recoverable_on_retry {
                        per_sector_results.insert(
                            sec_lba,
                            SectorMapRun {
                                start_lba: sec_lba,
                                sector_count: 1,
                                status: SectorRunStatus::BAD_SECTOR,
                                attempts: run.attempts + max_retries,
                                last_error: Some(format!(
                                    "{} (tras {} reintentos en Nivel 3)",
                                    bh.reason, max_retries
                                )),
                            },
                        );
                        push_audit_to_device(
                            &mut block_device,
                            3,
                            "DEEP_IMAGE_SECTOR_FAIL",
                            sec_lba,
                            sector_size,
                            AuditStatus::Warn,
                            format!(
                                "Sector LBA {} irrecuperable tras {} reintentos: {}",
                                sec_lba, max_retries, bh.reason
                            ),
                        );
                        continue;
                    }
                }

                let mut last_error = None;
                let mut recovered_data: Option<Vec<u8>> = None;
                let sector_started = std::time::Instant::now();
                let mut attempts_done: u32 = 0;
                for attempt in 0..max_retries {
                    if attempt > 0 {
                        if sector_budget_exhausted(sector_started) {
                            break;
                        }
                        retry_backoff(attempt);
                    }
                    attempts_done = attempt + 1;
                    match block_device.read_sectors_labeled(sec_lba, 1, "DEEP_IMAGE_SCRAPE", 3) {
                        Ok(data) if data.len() as u64 == sector_size => {
                            recovered_data = Some(data);
                            break;
                        }
                        Ok(_) => {
                            last_error = Some("Lectura incompleta en destino origen".to_string());
                        }
                        Err(err) => {
                            if err.is_device_gone() {
                                return Err(err);
                            }
                            last_error = Some(err.message);
                        }
                    }
                }

                match recovered_data {
                    Some(data) => {
                        clone_file.seek(SeekFrom::Start(sec_lba * sector_size))?;
                        clone_file.write_all(&data)?;
                        recovered_in_deep += 1;
                        per_sector_results.insert(
                            sec_lba,
                            SectorMapRun {
                                start_lba: sec_lba,
                                sector_count: 1,
                                status: SectorRunStatus::RECOVERED,
                                attempts: run.attempts + if bad_hit.is_some() { 2 } else { 1 },
                                last_error: None,
                            },
                        );
                    }
                    None => {
                        per_sector_results.insert(
                            sec_lba,
                            SectorMapRun {
                                start_lba: sec_lba,
                                sector_count: 1,
                                status: SectorRunStatus::BAD_SECTOR,
                                attempts: run.attempts + attempts_done.max(1),
                                last_error,
                            },
                        );
                    }
                }
            }

            // Restaurar orden ascendente de LBA para coalescer runs contiguos.
            for &sec_lba in &sector_indexes {
                if let Some(result) = per_sector_results.get(&sec_lba) {
                    run_results.push(result.clone());
                }
            }
        }

        refined_runs.extend(run_results);

        // Persistencia incremental: lo refinado más las zonas que aún faltan.
        let mut snapshot = refined_runs.clone();
        snapshot.extend(target_runs[i + 1..].iter().cloned());
        let mut partial_passes = base_record.passes_completed.clone();
        if use_split && !partial_passes.iter().any(|p| p == "SPLIT_PASS") {
            partial_passes.push("SPLIT_PASS".to_string());
        }
        if use_reverse && !partial_passes.iter().any(|p| p == "REVERSE_PASS") {
            partial_passes.push("REVERSE_PASS".to_string());
        }
        if !partial_passes.iter().any(|p| p == "SCRAPE_RETRIES") {
            partial_passes.push("SCRAPE_RETRIES".to_string());
        }
        let partial = make_image_record(
            session_id,
            device,
            &base_record.image_path,
            &base_record.image_file_name,
            &base_record.map_file_name,
            base_record.total_sectors,
            base_record.sector_size,
            base_record.block_size_sectors,
            ImageMode::Level3Deep,
            partial_passes,
            coalesce_runs(snapshot),
            base_record.source_sha256.clone(),
            String::new(),
            base_record.duration_ms + now_ms().saturating_sub(start_ms),
            &created_at,
        );
        // El clon debe estar en disco antes de confirmar el avance del mapa.
        clone_file.flush()?;
        clone_file.sync_data()?;
        write_map_atomic(&map_path, &partial)?;
    }

    clone_file.flush()?;
    clone_file.sync_data()?;
    drop(clone_file);

    let runs = coalesce_runs(refined_runs);
    let (recovered_sectors, pending_sectors, bad_sectors, trim_zero_sectors) =
        count_sector_stats(&runs);
    let image_capacity = base_record
        .total_sectors
        .saturating_mul(base_record.sector_size);
    let image_sha256 =
        crate::read_only::compute_baseline_sha256(&base_record.image_path, image_capacity)?;
    let now = utc_now_iso();
    let mut passes = base_record.passes_completed.clone();
    if use_split && !passes.iter().any(|p| p == "SPLIT_PASS") {
        passes.push("SPLIT_PASS".to_string());
    }
    if use_reverse && !passes.iter().any(|p| p == "REVERSE_PASS") {
        passes.push("REVERSE_PASS".to_string());
    }
    if !passes.iter().any(|p| p == "SCRAPE_RETRIES") {
        passes.push("SCRAPE_RETRIES".to_string());
    }

    let updated_record = DiskImageRecord {
        mode: ImageMode::Level3Deep,
        recovered_sectors,
        pending_sectors,
        bad_sectors,
        trim_zero_sectors,
        passes_completed: passes,
        image_sha256: image_sha256.clone(),
        sha256_match: base_record.source_sha256 == image_sha256,
        duration_ms: base_record.duration_ms + now_ms().saturating_sub(start_ms),
        updated_at: now.clone(),
        runs,
        ..base_record
    };

    write_map_atomic(&map_path, &updated_record)?;

    push_audit_to_device(
        &mut block_device,
        3,
        "DEEP_RETRY_IMAGE_COMPLETE",
        0,
        device.capacity_bytes,
        if bad_sectors > 0 { AuditStatus::Warn } else { AuditStatus::Ok },
        format!(
            "Nivel 3 completado: {} sectores adicionales rescatados ({} pendientes, {} sectores físicos dañados aislados). SHA-256 imagen={}...",
            recovered_in_deep,
            pending_sectors,
            bad_sectors,
            &image_sha256[..image_sha256.len().min(12)]
        ),
    );

    // Igual que el `auditSink: auditLogs` del TS: se conservan las entradas de
    // la pasada rápida (si la hubo) y se añaden las internas del Nivel 3.
    audit_logs.extend(block_device.drain_audit_logs());
    drop(block_device);

    on_progress(EngineProgressEvent {
        operation_id: format!("img-deep-{session_id}"),
        session_id: session_id.to_string(),
        level: 3,
        stage: "DEEP_IMAGE_DONE".to_string(),
        percent: 100,
        bytes_processed: device.capacity_bytes,
        current_lba: updated_record.total_sectors,
        message: format!(
            "Nivel 3 completado: {recovered_in_deep} sectores rescatados mediante split/lectura inversa."
        ),
        timestamp: now,
    });

    Ok(ImageOperationResult {
        image_record: updated_record,
        audit_logs,
    })
}

// ---------------------------------------------------------------------------
// carveUnallocatedSpaceOperation
// ---------------------------------------------------------------------------

struct CarveCtx {
    carved_files: Vec<CarvedFileEntry>,
    seen_offsets: HashSet<usize>,
    idx_counter: u64,
    /// Offset absoluto del inicio de la ventana actual. Los escáneres trabajan
    /// con offsets relativos a la ventana; aquí se convierten a absolutos.
    window_base: usize,
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    if off + 2 > buf.len() {
        return None;
    }
    Some(u16::from_le_bytes([buf[off], buf[off + 1]]))
}

fn read_u16_be(buf: &[u8], off: usize) -> Option<u16> {
    if off + 2 > buf.len() {
        return None;
    }
    Some(u16::from_be_bytes([buf[off], buf[off + 1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    if off + 4 > buf.len() {
        return None;
    }
    Some(u32::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn read_u32_be(buf: &[u8], off: usize) -> Option<u32> {
    if off + 4 > buf.len() {
        return None;
    }
    Some(u32::from_be_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
    ]))
}

fn read_u64_be(buf: &[u8], off: usize) -> Option<u64> {
    if off + 8 > buf.len() {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    Some(u64::from_be_bytes(b))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    if off + 8 > buf.len() {
        return None;
    }
    let mut b = [0u8; 8];
    b.copy_from_slice(&buf[off..off + 8]);
    Some(u64::from_le_bytes(b))
}

/// `Buffer.toString('ascii')`: igual que latin1 pero enmascarando el bit alto.
fn ascii_slice(buf: &[u8], range: std::ops::Range<usize>) -> String {
    buf.get(range)
        .map(|s| s.iter().map(|&b| (b & 0x7f) as char).collect())
        .unwrap_or_default()
}

#[allow(clippy::too_many_arguments)]
fn record_carved_artifact(
    ctx: &mut CarveCtx,
    session_id: &str,
    output_dir: &str,
    sector_size: u64,
    source_kind: SourceKind,
    sig: CarvedSignatureType,
    ext: &str,
    offset: usize,
    payload: &[u8],
    has_valid_footer: bool,
) -> EngineResult<()> {
    let offset = ctx.window_base.saturating_add(offset);
    if ctx.seen_offsets.contains(&offset) || payload.len() < 16 {
        return Ok(());
    }
    ctx.seen_offsets.insert(offset);

    let start_lba = (offset as u64) / sector_size;
    let idx = ctx.idx_counter;
    ctx.idx_counter += 1;
    let file_name = format!("carved_{:03}_LBA{}.{}", idx, start_lba, ext);
    let recovered_path = ensure_path_inside_base(
        output_dir,
        &std::path::Path::new(output_dir)
            .join(&file_name)
            .to_string_lossy(),
    )?;
    std::fs::write(&recovered_path, payload)?;

    let sha256 = sha256_hex(payload);
    let preview_len = payload.len().min(16);
    let header_preview_hex = payload[..preview_len]
        .iter()
        .map(|b| format!("{:02X}", b))
        .collect::<Vec<_>>()
        .join(" ");

    ctx.carved_files.push(CarvedFileEntry {
        id: None,
        session_id: session_id.to_string(),
        signature_id: sig,
        extension: ext.to_string(),
        file_name: file_name.clone(),
        start_lba,
        byte_offset: offset as u64,
        size_bytes: payload.len() as u64,
        has_valid_footer,
        source_kind,
        confidence: if has_valid_footer {
            RecoveryConfidence::ALTA
        } else {
            RecoveryConfidence::MEDIA
        },
        sha256,
        header_preview_hex,
        recovered_path: recovered_path.clone(),
        download_url: format!(
            "/api/carved/{}/{}",
            urlencode(session_id),
            urlencode(&file_name)
        ),
    });
    Ok(())
}

fn carved_signature_label(sig: &CarvedSignatureType) -> &'static str {
    match sig {
        CarvedSignatureType::PNG => "PNG",
        CarvedSignatureType::JPEG => "JPEG",
        CarvedSignatureType::GIF => "GIF",
        CarvedSignatureType::PDF => "PDF",
        CarvedSignatureType::ZIP => "ZIP",
        CarvedSignatureType::DOCX => "DOCX",
        CarvedSignatureType::XLSX => "XLSX",
        CarvedSignatureType::PPTX => "PPTX",
        CarvedSignatureType::SQLITE => "SQLITE",
        CarvedSignatureType::WAV => "WAV",
        CarvedSignatureType::AVI => "AVI",
        CarvedSignatureType::MP4 => "MP4",
        CarvedSignatureType::HEIC => "HEIC",
        CarvedSignatureType::AVIF => "AVIF",
        CarvedSignatureType::MP3 => "MP3",
        CarvedSignatureType::EXE => "EXE",
        CarvedSignatureType::ELF => "ELF",
    }
}

/// Tipo de contenedor ISO BMFF detectado por sus *brands*.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum IsoBmffKind {
    Heic,
    Avif,
    Mp4,
}

fn is_heif_brand(brand: &[u8]) -> bool {
    matches!(
        brand,
        b"heic"
            | b"heix"
            | b"heim"
            | b"heis"
            | b"hevc"
            | b"hevx"
            | b"hevm"
            | b"hevs"
            | b"mif1"
            | b"msf1"
    )
}

fn is_avif_brand(brand: &[u8]) -> bool {
    brand == b"avif" || brand == b"avis"
}

/// Clasifica un `ftyp` ISO BMFF como HEIC, AVIF o MP4 genérico. Revisa tanto
/// el *major brand* como la lista de *compatible brands*: hay HEIC/AVIF cuyo
/// major brand es `mif1`.
fn classify_iso_bmff(full_buf: &[u8], off: usize) -> IsoBmffKind {
    let major = full_buf.get(off + 8..off + 12).unwrap_or(&[]);
    let mut has_heif = is_heif_brand(major);
    let mut has_avif = is_avif_brand(major);

    let box_size = read_u32_be(full_buf, off).unwrap_or(0) as usize;
    // El ftyp real ocupa decenas de bytes; acotar evita recorrer un `mdat`
    // entero buscando brands si el tamaño declarado está corrupto.
    let ftyp_end = if box_size >= 16 {
        off.saturating_add(box_size)
            .min(full_buf.len())
            .min(off.saturating_add(4096))
    } else {
        off
    };
    let mut cursor = off.saturating_add(16);
    while cursor + 4 <= ftyp_end {
        let brand = &full_buf[cursor..cursor + 4];
        has_heif |= is_heif_brand(brand);
        has_avif |= is_avif_brand(brand);
        cursor += 4;
    }

    if has_avif {
        IsoBmffKind::Avif
    } else if has_heif {
        IsoBmffKind::Heic
    } else {
        IsoBmffKind::Mp4
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{:02X}", b)),
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
pub fn carve_unallocated_space_operation(
    session_id: &str,
    device: &DiskDevice,
    signatures: Option<&[CarvedSignatureType]>,
    prefer_clone_image: Option<bool>,
    custom_output_dir: Option<&str>,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(EngineProgressEvent),
) -> EngineResult<CarveOperationResult> {
    const ALL_SIGNATURES: [CarvedSignatureType; 17] = [
        CarvedSignatureType::PNG,
        CarvedSignatureType::JPEG,
        CarvedSignatureType::GIF,
        CarvedSignatureType::PDF,
        CarvedSignatureType::ZIP,
        CarvedSignatureType::DOCX,
        CarvedSignatureType::XLSX,
        CarvedSignatureType::PPTX,
        CarvedSignatureType::SQLITE,
        CarvedSignatureType::WAV,
        CarvedSignatureType::AVI,
        CarvedSignatureType::MP4,
        CarvedSignatureType::HEIC,
        CarvedSignatureType::AVIF,
        CarvedSignatureType::MP3,
        CarvedSignatureType::EXE,
        CarvedSignatureType::ELF,
    ];

    // CarvedSignatureType no deriva Hash en contract.rs → Vec + contains()
    // (semánticamente equivalente al Set del TS a efectos de este escaneo).
    let allowed_sigs: Vec<CarvedSignatureType> = match signatures {
        Some(sigs) if !sigs.is_empty() => sigs.to_vec(),
        _ => ALL_SIGNATURES.to_vec(),
    };

    let images_base = images_dir();
    let clone_path = ensure_path_inside_base(
        &images_base.to_string_lossy(),
        &images_base
            .join(session_id)
            .join("imagen_sector_guard.img")
            .to_string_lossy(),
    )?;
    let clone_path_buf = std::path::Path::new(&clone_path);
    let clone_present = clone_path_buf.is_file();
    // Un clon truncado (imagen abortada) no cubre el origen: usarlo silenciaría
    // la mitad del escaneo. Solo se acepta si alcanza los sectores del origen.
    let clone_complete = clone_present
        && std::fs::metadata(clone_path_buf)
            .map(|m| {
                let ss = device.sector_size.max(1);
                m.len() > 0 && m.len() / ss >= device.capacity_bytes / ss
            })
            .unwrap_or(false);
    let use_clone = prefer_clone_image.unwrap_or(true) && clone_complete;
    let scan_path = if use_clone {
        clone_path
    } else {
        device.source_path.clone()
    };
    let source_kind = if use_clone {
        SourceKind::CloneImage
    } else {
        SourceKind::SourceReadOnly
    };
    let clone_note = if prefer_clone_image.unwrap_or(true) && clone_present && !clone_complete {
        " (clon incompleto detectado: se lee el origen)"
    } else {
        ""
    };

    let carved_base = carved_dir();
    let output_dir = match custom_output_dir {
        Some(dir) => resolve_path(dir),
        None => ensure_path_inside_base(
            &carved_base.to_string_lossy(),
            &carved_base.join(session_id).to_string_lossy(),
        )?,
    };
    assert_destination_distinct_from_source(&output_dir, &device.source_path)?;
    std::fs::create_dir_all(&output_dir)?;
    // Limpieza de artefactos carved_* previos en el directorio de salida.
    if let Ok(entries) = std::fs::read_dir(&output_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("carved_") {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }

    if let Some(cancel) = is_cancelled {
        if cancel() {
            return Err(EngineError::new(
                EngineErrorCode::CANCELLED,
                "Escaneo de carving Nivel 4 cancelado por el usuario.",
                true,
            ));
        }
    }

    let target_label = if use_clone {
        format!("{} [Clon Nivel 2/3]", device.display_name)
    } else {
        device.display_name.clone()
    };
    let mut block_device = ReadOnlyBlockDevice::open(
        &scan_path,
        &open_options_for(device, session_id, &target_label),
    )?;
    let sector_size = device.sector_size;

    let result = (|| -> EngineResult<CarveOperationResult> {
        on_progress(EngineProgressEvent {
            operation_id: format!("carve-{session_id}"),
            session_id: session_id.to_string(),
            level: 4,
            stage: "CARVE_SIGNATURE_SCAN".to_string(),
            percent: 25,
            bytes_processed: 0,
            current_lba: 0,
            message: format!(
                "Nivel 4 · Escaneando {} firmas binarias ({}{})...",
                ALL_SIGNATURES.len(),
                if use_clone {
                    "sobre clon aislado"
                } else {
                    "solo lectura directa O_RDONLY"
                },
                clone_note
            ),
            timestamp: utc_now_iso(),
        });

        let mut ctx = CarveCtx {
            carved_files: Vec::new(),
            seen_offsets: HashSet::new(),
            idx_counter: 1,
            window_base: 0,
        };

        // Recorrer el espacio NO ASIGNADO del origen en ventanas solapadas.
        // El mapa real ($Bitmap de NTFS / tabla FAT32) evita reconstruir
        // artefactos que pertenecen a archivos activos. Si no hay un mapa
        // fiable, `build_unallocated_map` devuelve todo el dispositivo libre.
        let step = sector_size.max(1) as usize;
        let total_size = block_device.size_bytes;
        let window_bytes: u64 = 16 * 1024 * 1024;
        let stride = window_bytes
            .saturating_sub(MAX_CARVE_SIZE_BYTES as u64)
            .max(1);

        let allocation = crate::parsers::allocation::build_unallocated_map(&mut block_device);
        let scan_total: u64 = allocation
            .ranges
            .iter()
            .map(|(start, end)| end.saturating_sub(*start))
            .sum();
        if !allocation.warnings.is_empty() {
            let detail = allocation
                .warnings
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(" ");
            push_audit_to_device(
                &mut block_device,
                4,
                "CARVE_ALLOC_MAP",
                0,
                scan_total,
                AuditStatus::Warn,
                format!(
                    "Mapa de asignación {}: {}",
                    if allocation.mapped {
                        "aplicado con avisos"
                    } else {
                        "no disponible"
                    },
                    detail
                ),
            );
        }
        let allocation_message = if allocation.mapped {
            format!(
                "Nivel 4 · Mapa de asignación: {:.1} MiB libres de {:.1} MiB ({:.1} MiB asignados; {} partición(es) con mapa).",
                scan_total as f64 / (1024.0 * 1024.0),
                allocation.total_bytes as f64 / (1024.0 * 1024.0),
                allocation.allocated_bytes as f64 / (1024.0 * 1024.0),
                allocation.mapped_partitions
            )
        } else {
            "Nivel 4 · Mapa de asignación no disponible; se escanea todo el origen.".to_string()
        };
        on_progress(EngineProgressEvent {
            operation_id: format!("carve-{session_id}"),
            session_id: session_id.to_string(),
            level: 4,
            stage: "CARVE_ALLOC_MAP".to_string(),
            percent: 25,
            bytes_processed: 0,
            current_lba: 0,
            message: allocation_message,
            timestamp: utc_now_iso(),
        });

        let mut scanned_bytes: u64 = 0;
        for (range_start, range_end) in &allocation.ranges {
            if *range_end <= *range_start {
                continue;
            }
            let mut base: u64 = *range_start;
            loop {
                let window_len = window_bytes.min(range_end.saturating_sub(base));
                if window_len == 0 {
                    break;
                }
                let full_buf =
                    block_device.read_bytes_labeled(base, window_len, "CARVE_RAW_SCAN", 4)?;
                let full_len = full_buf.len();
                ctx.window_base = base as usize;
                // Escaneo por fronteras de sector y cabeceras de firma conocidas.
                let mut off: usize = 0;
                while off + 16 < full_len {
                    if let Some(cancel) = is_cancelled {
                        if cancel() {
                            return Err(EngineError::new(
                                EngineErrorCode::CANCELLED,
                                "Carving Nivel 4 cancelado por el usuario.",
                                true,
                            ));
                        }
                    }

                    // PNG
                    if allowed_sigs.contains(&CarvedSignatureType::PNG)
                        && full_buf.get(off..off + 8) == Some(PNG_HEADER)
                    {
                        if let Some(end_idx) = find_sub(&full_buf, PNG_FOOTER, off + 8) {
                            if end_idx > off && end_idx - off <= MAX_CARVE_SIZE_BYTES {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::PNG,
                                    "png",
                                    off,
                                    &full_buf[off..end_idx + PNG_FOOTER.len()],
                                    true,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    // JPEG
                    if allowed_sigs.contains(&CarvedSignatureType::JPEG)
                        && full_buf.get(off..off + 3) == Some(JPEG_HEADER)
                        && [0xe0u8, 0xe1, 0xe2, 0xdb, 0xc0]
                            .contains(&full_buf.get(off + 3).copied().unwrap_or(0))
                    {
                        if let Some(end_idx) = find_sub(&full_buf, JPEG_FOOTER, off + 4) {
                            if end_idx > off && end_idx - off <= MAX_CARVE_SIZE_BYTES {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::JPEG,
                                    "jpg",
                                    off,
                                    &full_buf[off..end_idx + JPEG_FOOTER.len()],
                                    true,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    // GIF87a / GIF89a
                    if allowed_sigs.contains(&CarvedSignatureType::GIF)
                        && (full_buf.get(off..off + 6) == Some(GIF87_HEADER)
                            || full_buf.get(off..off + 6) == Some(GIF89_HEADER))
                    {
                        if let Some(end_idx) = find_sub(&full_buf, GIF_FOOTER, off + 10) {
                            if end_idx > off && end_idx - off <= MAX_CARVE_SIZE_BYTES {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::GIF,
                                    "gif",
                                    off,
                                    &full_buf[off..end_idx + GIF_FOOTER.len()],
                                    true,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    // PDF
                    if allowed_sigs.contains(&CarvedSignatureType::PDF)
                        && full_buf.get(off..off + 7) == Some(PDF_HEADER)
                    {
                        if let Some(eof_idx) = find_sub(&full_buf, PDF_FOOTER, off + 8) {
                            if eof_idx > off && eof_idx - off <= MAX_CARVE_SIZE_BYTES {
                                let mut end_pos = eof_idx + PDF_FOOTER.len();
                                if full_buf.get(end_pos) == Some(&0x0d) {
                                    end_pos += 1;
                                }
                                if full_buf.get(end_pos) == Some(&0x0a) {
                                    end_pos += 1;
                                }
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::PDF,
                                    "pdf",
                                    off,
                                    &full_buf[off..end_pos.min(full_len)],
                                    true,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    // ZIP y Office OpenXML (DOCX / XLSX / PPTX)
                    if (allowed_sigs.contains(&CarvedSignatureType::ZIP)
                        || allowed_sigs.contains(&CarvedSignatureType::DOCX)
                        || allowed_sigs.contains(&CarvedSignatureType::XLSX)
                        || allowed_sigs.contains(&CarvedSignatureType::PPTX))
                        && full_buf.get(off..off + 4) == Some(ZIP_HEADER)
                    {
                        if let Some(eocd_idx) = find_sub(&full_buf, ZIP_EOCD, off + 30) {
                            if eocd_idx > off
                                && eocd_idx + 22 <= full_len
                                && eocd_idx - off <= MAX_CARVE_SIZE_BYTES
                            {
                                let comment_len =
                                    read_u16_le(&full_buf, eocd_idx + 20).unwrap_or(0) as usize;
                                let total_zip_len =
                                    (full_len - off).min(eocd_idx - off + 22 + comment_len);
                                let zip_payload = &full_buf[off..off + total_zip_len];
                                let marker_len = zip_payload.len().min(4096);
                                let marker_slice = &zip_payload[..marker_len];
                                let mut detected_sig = CarvedSignatureType::ZIP;
                                let mut detected_ext = "zip";
                                let has_word = marker_slice.windows(5).any(|w| w == b"word/");
                                let has_xl = marker_slice.windows(3).any(|w| w == b"xl/");
                                let has_ppt = marker_slice.windows(4).any(|w| w == b"ppt/");
                                if has_word && allowed_sigs.contains(&CarvedSignatureType::DOCX) {
                                    detected_sig = CarvedSignatureType::DOCX;
                                    detected_ext = "docx";
                                } else if has_xl
                                    && allowed_sigs.contains(&CarvedSignatureType::XLSX)
                                {
                                    detected_sig = CarvedSignatureType::XLSX;
                                    detected_ext = "xlsx";
                                } else if has_ppt
                                    && allowed_sigs.contains(&CarvedSignatureType::PPTX)
                                {
                                    detected_sig = CarvedSignatureType::PPTX;
                                    detected_ext = "pptx";
                                }
                                if allowed_sigs.contains(&detected_sig) {
                                    record_carved_artifact(
                                        &mut ctx,
                                        session_id,
                                        &output_dir,
                                        sector_size,
                                        source_kind,
                                        detected_sig,
                                        detected_ext,
                                        off,
                                        zip_payload,
                                        true,
                                    )?;
                                    off += step;
                                    continue;
                                }
                            }
                        }
                    }

                    // Cabecera de base de datos SQLite
                    if allowed_sigs.contains(&CarvedSignatureType::SQLITE)
                        && full_buf.get(off..off + 16) == Some(SQLITE_HEADER)
                    {
                        let page_size_raw = read_u16_be(&full_buf, off + 16).unwrap_or(0);
                        let page_size = if page_size_raw == 1 {
                            65536u64
                        } else {
                            page_size_raw as u64
                        };
                        let page_count = read_u32_be(&full_buf, off + 28).unwrap_or(0) as u64;
                        let db_size = page_size * page_count.max(1);
                        if page_size >= 512
                            && db_size <= MAX_CARVE_SIZE_BYTES as u64
                            && off as u64 + db_size <= full_len as u64
                        {
                            record_carved_artifact(
                                &mut ctx,
                                session_id,
                                &output_dir,
                                sector_size,
                                source_kind,
                                CarvedSignatureType::SQLITE,
                                "sqlite",
                                off,
                                &full_buf[off..off + db_size as usize],
                                true,
                            )?;
                            off += step;
                            continue;
                        }
                    }

                    // Contenedores RIFF (WAV / AVI)
                    if (allowed_sigs.contains(&CarvedSignatureType::WAV)
                        || allowed_sigs.contains(&CarvedSignatureType::AVI))
                        && off + 12 <= full_len
                        && full_buf.get(off..off + 4) == Some(b"RIFF")
                    {
                        let riff_chunk_size = read_u32_le(&full_buf, off + 4).unwrap_or(0) as u64;
                        let riff_type = ascii_slice(&full_buf, off + 8..off + 12);
                        let total_riff_len = riff_chunk_size + 8;
                        if total_riff_len >= 16
                            && total_riff_len <= MAX_CARVE_SIZE_BYTES as u64
                            && off as u64 + total_riff_len <= full_len as u64
                        {
                            if riff_type == "WAVE"
                                && allowed_sigs.contains(&CarvedSignatureType::WAV)
                            {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::WAV,
                                    "wav",
                                    off,
                                    &full_buf[off..off + total_riff_len as usize],
                                    true,
                                )?;
                                off += step;
                                continue;
                            }
                            if riff_type == "AVI "
                                && allowed_sigs.contains(&CarvedSignatureType::AVI)
                            {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::AVI,
                                    "avi",
                                    off,
                                    &full_buf[off..off + total_riff_len as usize],
                                    true,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    // ISO BMFF: MP4, HEIC/HEIF y AVIF comparten el mismo
                    // contenedor; se distinguen por las *brands* del `ftyp`.
                    if (allowed_sigs.contains(&CarvedSignatureType::MP4)
                        || allowed_sigs.contains(&CarvedSignatureType::HEIC)
                        || allowed_sigs.contains(&CarvedSignatureType::AVIF))
                        && off + 12 <= full_len
                        && full_buf.get(off + 4..off + 8) == Some(b"ftyp")
                    {
                        let kind = classify_iso_bmff(&full_buf, off);
                        let (sig, ext, selected) = match kind {
                            IsoBmffKind::Heic => (
                                CarvedSignatureType::HEIC,
                                "heic",
                                allowed_sigs.contains(&CarvedSignatureType::HEIC),
                            ),
                            IsoBmffKind::Avif => (
                                CarvedSignatureType::AVIF,
                                "avif",
                                allowed_sigs.contains(&CarvedSignatureType::AVIF),
                            ),
                            IsoBmffKind::Mp4 => (
                                CarvedSignatureType::MP4,
                                "mp4",
                                allowed_sigs.contains(&CarvedSignatureType::MP4),
                            ),
                        };
                        if selected {
                            let mut box_cursor = off;
                            let mut valid_boxes: usize = 0;
                            while box_cursor + 8 <= full_len
                                && box_cursor - off < MAX_CARVE_SIZE_BYTES
                            {
                                let raw_size =
                                    read_u32_be(&full_buf, box_cursor).unwrap_or(0) as usize;
                                let box_type =
                                    ascii_slice(&full_buf, box_cursor + 4..box_cursor + 8);
                                let printable = box_type.len() == 4
                                    && box_type.bytes().all(|b| (0x20..=0x7e).contains(&b));
                                if !printable {
                                    break;
                                }
                                let box_end = match raw_size {
                                    // size == 0: el box llega hasta el final del
                                    // medio; se acota a la ventana de carving.
                                    0 => {
                                        let end =
                                            full_len.min(off.saturating_add(MAX_CARVE_SIZE_BYTES));
                                        if end <= box_cursor {
                                            break;
                                        }
                                        valid_boxes += 1;
                                        box_cursor = end;
                                        break;
                                    }
                                    // size == 1: tamaño de 64 bits tras el tipo.
                                    1 => {
                                        let Some(large) = read_u64_be(&full_buf, box_cursor + 8)
                                        else {
                                            break;
                                        };
                                        if large < 16 || large > (full_len - box_cursor) as u64 {
                                            break;
                                        }
                                        box_cursor + large as usize
                                    }
                                    n if n < 8 => break,
                                    n => {
                                        if n > full_len - box_cursor {
                                            break;
                                        }
                                        box_cursor + n
                                    }
                                };
                                valid_boxes += 1;
                                box_cursor = box_end;
                            }
                            if valid_boxes >= 1
                                && box_cursor - off >= 16
                                && box_cursor - off <= MAX_CARVE_SIZE_BYTES
                            {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    sig,
                                    ext,
                                    off,
                                    &full_buf[off..box_cursor],
                                    valid_boxes >= 2,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    // MP3 con cabecera de etiqueta ID3v2
                    if allowed_sigs.contains(&CarvedSignatureType::MP3)
                        && off + 10 <= full_len
                        && full_buf.get(off..off + 3) == Some(b"ID3")
                        && (2..=4).contains(&full_buf.get(off + 3).copied().unwrap_or(0))
                    {
                        // Tamaño de etiqueta ID3 synchsafe de 28 bits
                        let tag_size = (((full_buf[off + 6] & 0x7f) as usize) << 21)
                            | (((full_buf[off + 7] & 0x7f) as usize) << 14)
                            | (((full_buf[off + 8] & 0x7f) as usize) << 7)
                            | ((full_buf[off + 9] & 0x7f) as usize);
                        let min_len = 10 + tag_size;
                        if (16..=MAX_CARVE_SIZE_BYTES).contains(&min_len)
                            && off + min_len <= full_len
                        {
                            // Incluye frames MPEG MP3 contiguos si están justo tras la etiqueta ID3
                            let mut end_cursor = off + min_len;
                            if end_cursor + 4 <= full_len
                                && full_buf[end_cursor] == 0xff
                                && (full_buf[end_cursor + 1] & 0xe0) == 0xe0
                            {
                                end_cursor = full_len.min(end_cursor + 4096);
                            }
                            record_carved_artifact(
                                &mut ctx,
                                session_id,
                                &output_dir,
                                sector_size,
                                source_kind,
                                CarvedSignatureType::MP3,
                                "mp3",
                                off,
                                &full_buf[off..end_cursor],
                                true,
                            )?;
                            off += step;
                            continue;
                        }
                    }

                    // Ejecutable Windows PE (cabecera MZ + PE\0\0)
                    if allowed_sigs.contains(&CarvedSignatureType::EXE)
                        && off + 64 <= full_len
                        && full_buf[off] == 0x4d
                        && full_buf[off + 1] == 0x5a
                    {
                        let pe_off = read_u32_le(&full_buf, off + 60).unwrap_or(0);
                        if (64..=1024).contains(&pe_off)
                            && off + pe_off as usize + 24 <= full_len
                            && full_buf.get(off + pe_off as usize..off + pe_off as usize + 4)
                                == Some(&[0x50, 0x45, 0x00, 0x00][..])
                        {
                            let num_sections =
                                read_u16_le(&full_buf, off + pe_off as usize + 6).unwrap_or(0);
                            let opt_size = read_u16_le(&full_buf, off + pe_off as usize + 20)
                                .unwrap_or(0) as usize;
                            let sec_table_start = off + pe_off as usize + 24 + opt_size;
                            let mut max_end = pe_off as usize + 24 + opt_size;
                            for s in 0..num_sections.min(16) as usize {
                                let sec_off = sec_table_start + s * 40;
                                if sec_off + 24 > full_len {
                                    break;
                                }
                                let raw_size =
                                    read_u32_le(&full_buf, sec_off + 16).unwrap_or(0) as usize;
                                let raw_ptr =
                                    read_u32_le(&full_buf, sec_off + 20).unwrap_or(0) as usize;
                                if raw_ptr + raw_size > max_end {
                                    max_end = raw_ptr + raw_size;
                                }
                            }
                            let bounded = max_end.min(full_len - off).min(MAX_CARVE_SIZE_BYTES);
                            if bounded >= 128 {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::EXE,
                                    "exe",
                                    off,
                                    &full_buf[off..off + bounded],
                                    max_end <= full_len - off,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    // Binario Linux ELF
                    if allowed_sigs.contains(&CarvedSignatureType::ELF)
                        && off + 64 <= full_len
                        && full_buf.get(off..off + 4) == Some(ELF_HEADER)
                    {
                        let is64 = full_buf.get(off + 4) == Some(&2);
                        if is64 && off + 64 <= full_len {
                            let shoff = read_u64_le(&full_buf, off + 40).unwrap_or(0);
                            let shentsize = read_u16_le(&full_buf, off + 58).unwrap_or(0) as u64;
                            let shnum = read_u16_le(&full_buf, off + 60).unwrap_or(0) as u64;
                            let elf_len = if shoff > 0 && shnum > 0 {
                                shoff.saturating_add(shentsize.saturating_mul(shnum))
                            } else {
                                4096
                            };
                            if elf_len >= 64
                                && elf_len <= MAX_CARVE_SIZE_BYTES as u64
                                && off as u64 + elf_len <= full_len as u64
                            {
                                record_carved_artifact(
                                    &mut ctx,
                                    session_id,
                                    &output_dir,
                                    sector_size,
                                    source_kind,
                                    CarvedSignatureType::ELF,
                                    "elf",
                                    off,
                                    &full_buf[off..off + elf_len as usize],
                                    shoff > 0,
                                )?;
                                off += step;
                                continue;
                            }
                        }
                    }

                    off += step;
                }

                // Progreso real por ventana: el escaneo recorre todo el origen.
                scanned_bytes = scanned_bytes.saturating_add(full_len as u64);
                let percent: i64 =
                    25 + ((scanned_bytes.saturating_mul(60) / scan_total.max(1)).min(60) as i64);
                on_progress(EngineProgressEvent {
                    operation_id: format!("carve-{session_id}"),
                    session_id: session_id.to_string(),
                    level: 4,
                    stage: "CARVE_SIGNATURE_SCAN".to_string(),
                    percent,
                    bytes_processed: scanned_bytes,
                    current_lba: base / sector_size.max(1),
                    message: format!(
                    "Nivel 4 · Escaneando firmas en espacio no asignado ({:.1}% de {:.1} MiB)...",
                    (scanned_bytes as f64 / scan_total.max(1) as f64) * 100.0,
                    scan_total as f64 / (1024.0 * 1024.0)
                ),
                    timestamp: utc_now_iso(),
                });

                if base.saturating_add(stride) >= *range_end {
                    break;
                }
                base = base.saturating_add(stride);
            }
        }

        let carved_files = std::mem::take(&mut ctx.carved_files);

        push_audit_to_device(
            &mut block_device,
            4,
            "CARVE_UNALLOCATED_DONE",
            0,
            total_size,
            AuditStatus::Ok,
            format!(
                "Nivel 4 completado ({}): {} artefacto(s) reconstruido(s) por firma binaria en {} de {} bytes de espacio no asignado.",
                sector_run_status_str_doc(source_kind),
                carved_files.len(),
                scan_total,
                total_size
            ),
        );

        on_progress(EngineProgressEvent {
            operation_id: format!("carve-{session_id}"),
            session_id: session_id.to_string(),
            level: 4,
            stage: "CARVE_DONE".to_string(),
            percent: 100,
            bytes_processed: total_size,
            current_lba: total_size / sector_size.max(1),
            message: format!(
                "Nivel 4 completado: {} archivo(s) reconstruido(s).",
                carved_files.len()
            ),
            timestamp: utc_now_iso(),
        });

        Ok(CarveOperationResult {
            carved_files,
            source_kind,
            audit_logs: Vec::new(),
        })
    })();

    // `auditSink: auditLogs` del TS: se devuelven OPEN_READ_ONLY, la lectura
    // CARVE_RAW_SCAN y el cierre, en orden.
    let mut result = result;
    if let Ok(res) = result.as_mut() {
        res.audit_logs = block_device.drain_audit_logs();
    }
    // El device se suelta aquí (equivale a blockDevice.close() en el finally del TS).
    drop(block_device);

    result
}

/// Etiqueta legible del SourceKind para los textos de auditoría.
fn sector_run_status_str_doc(kind: SourceKind) -> &'static str {
    match kind {
        SourceKind::CloneImage => "CLONE_IMAGE",
        SourceKind::SourceReadOnly => "SOURCE_READ_ONLY",
    }
}

// ---------------------------------------------------------------------------
// extractCarvedBundleToZip
// ---------------------------------------------------------------------------

pub fn extract_carved_bundle_to_zip(
    session_id: &str,
    carved_files: &[CarvedFileEntry],
) -> EngineResult<CarvedBundleResult> {
    let carved_base = carved_dir();
    let output_dir = ensure_path_inside_base(
        &carved_base.to_string_lossy(),
        &carved_base.join(session_id).to_string_lossy(),
    )?;
    std::fs::create_dir_all(&output_dir)?;

    let zip_name = format!("carving_nivel4_{session_id}.zip");
    let destination_path = ensure_path_inside_base(
        &output_dir,
        &std::path::Path::new(&output_dir)
            .join(&zip_name)
            .to_string_lossy(),
    )?;
    let mut manifest: Vec<String> = vec![
        "Zainder Recovery Pro — Manifiesto de Carving Nivel 4".to_string(),
        format!("Sesión: {session_id}"),
        format!("Fecha UTC: {}", utc_now_iso()),
        "---".to_string(),
    ];

    // ZIP en streaming: cada artefacto se copia del disco al ZIP por bloques.
    let build_result = (|| -> EngineResult<(u64, String)> {
        let file = std::fs::File::create(&destination_path)?;
        let mut zip = crate::zip_builder::ZipStreamWriter::new(std::io::BufWriter::new(file));

        for c in carved_files {
            if !std::path::Path::new(&c.recovered_path).exists() {
                continue;
            }
            zip.start_file(&c.file_name)?;
            let mut source = std::fs::File::open(&c.recovered_path)?;
            let copied = std::io::copy(&mut source, &mut zip)?;
            manifest.push(format!(
                "{} | {} | LBA={} | {}B | SHA-256={}",
                c.file_name,
                carved_signature_label(&c.signature_id),
                c.start_lba,
                copied,
                c.sha256
            ));
        }

        let mut manifest_bytes = manifest.join("\n").into_bytes();
        manifest_bytes.push(b'\n');
        zip.start_file("_MANIFIESTO_CARVING_SHA256.txt")?;
        zip.write_all(&manifest_bytes)?;

        let buffered = zip.finish()?;
        let file = buffered
            .into_inner()
            .map_err(|e| EngineError::internal(format!("Error volcando el ZIP de carving: {e}")))?;
        file.sync_all()?;
        drop(file);

        let sha256 = crate::util::sha256_file(std::path::Path::new(&destination_path))?;
        let bytes_written = std::fs::metadata(&destination_path)?.len();
        Ok((bytes_written, sha256))
    })();

    let (bytes_written, sha256) = match build_result {
        Ok(values) => values,
        Err(err) => {
            let _ = std::fs::remove_file(&destination_path);
            return Err(err);
        }
    };

    Ok(CarvedBundleResult {
        safe_file_name: zip_name,
        destination_path,
        bytes_written,
        sha256,
    })
}

#[cfg(test)]
mod robustness_tests {
    use super::*;

    /// Fuente falsa que falla en LBAs concretos, para ejercitar la división
    /// recursiva sin hardware real.
    struct FakeSource {
        sector_size: u64,
        bad: HashSet<u64>,
        data: Vec<u8>,
    }

    impl ImagingSource for FakeSource {
        fn read_sectors_labeled(
            &mut self,
            lba: u64,
            count: u32,
            _operation_label: &str,
            _level: i64,
        ) -> EngineResult<Vec<u8>> {
            if count == 0 {
                return Ok(Vec::new());
            }
            for sector in lba..lba + u64::from(count) {
                if self.bad.contains(&sector) {
                    return Err(EngineError::new(
                        EngineErrorCode::IO_TIMEOUT,
                        format!("sector {sector} ilegible"),
                        true,
                    ));
                }
            }
            let start = (lba * self.sector_size) as usize;
            let stop = start + count as usize * self.sector_size as usize;
            Ok(self.data[start..stop].to_vec())
        }
    }

    fn patterned_source(total_sectors: u64, bad: &[u64]) -> (FakeSource, u64) {
        let sector_size = 512u64;
        let mut data = vec![0u8; (total_sectors * sector_size) as usize];
        for (index, byte) in data.iter_mut().enumerate() {
            *byte = ((index % 251) + 1) as u8;
        }
        (
            FakeSource {
                sector_size,
                bad: bad.iter().copied().collect(),
                data,
            },
            sector_size,
        )
    }

    #[test]
    fn image_recovery_isolates_bad_sector_without_aborting() {
        let (mut source, sector_size) = patterned_source(16, &[5]);
        let total_bytes = (16 * sector_size) as usize;
        let mut out = std::io::Cursor::new(vec![0u8; total_bytes]);
        let mut runs = Vec::new();

        let recovered = image_range_with_recovery(
            &mut source,
            &mut out,
            0,
            16,
            sector_size,
            "TEST_READ",
            2,
            false,
            &mut runs,
        )
        .expect("la recuperación no debe abortar");

        assert_eq!(recovered, 15);
        let buffer = out.into_inner();
        assert_eq!(buffer.len(), total_bytes);
        assert!(buffer[5 * 512..6 * 512].iter().all(|&b| b == 0));
        assert!(buffer[4 * 512..5 * 512].iter().any(|&b| b != 0));
        assert!(buffer[6 * 512..7 * 512].iter().any(|&b| b != 0));

        let bad_runs: Vec<&SectorMapRun> = runs
            .iter()
            .filter(|run| run.status == SectorRunStatus::BAD_SECTOR)
            .collect();
        assert_eq!(bad_runs.len(), 1);
        assert_eq!(bad_runs[0].start_lba, 5);
        assert_eq!(bad_runs[0].sector_count, 1);
    }

    #[test]
    fn image_recovery_survives_multiple_bad_sectors() {
        let (mut source, sector_size) = patterned_source(32, &[3, 17, 18]);
        let mut out = std::io::Cursor::new(vec![0u8; (32 * sector_size) as usize]);
        let mut runs = Vec::new();

        let recovered = image_range_with_recovery(
            &mut source,
            &mut out,
            0,
            32,
            sector_size,
            "TEST_READ",
            2,
            false,
            &mut runs,
        )
        .expect("la recuperación no debe abortar");

        assert_eq!(recovered, 29);
        let buffer = out.into_inner();
        for bad in [3u64, 17, 18] {
            let start = (bad * sector_size) as usize;
            assert!(buffer[start..start + sector_size as usize]
                .iter()
                .all(|&b| b == 0));
        }
        let bad_total: u64 = runs
            .iter()
            .filter(|run| run.status == SectorRunStatus::BAD_SECTOR)
            .map(|run| run.sector_count)
            .sum();
        assert_eq!(bad_total, 3);
    }

    #[test]
    fn coverage_resumes_only_contiguous_prefix() {
        let runs = vec![
            SectorMapRun {
                start_lba: 0,
                sector_count: 4,
                status: SectorRunStatus::RECOVERED,
                attempts: 1,
                last_error: None,
            },
            SectorMapRun {
                start_lba: 4,
                sector_count: 2,
                status: SectorRunStatus::BAD_SECTOR,
                attempts: 1,
                last_error: Some("zona mala".to_string()),
            },
            SectorMapRun {
                start_lba: 8,
                sector_count: 2,
                status: SectorRunStatus::RECOVERED,
                attempts: 1,
                last_error: None,
            },
        ];

        assert_eq!(compute_covered_sectors(&runs, 10), 6);
        assert_eq!(compute_covered_sectors(&runs, 6), 6);

        let prefix = runs_covering_prefix(&runs, 5);
        assert_eq!(prefix.len(), 2);
        assert_eq!(prefix[0].sector_count, 4);
        assert_eq!(prefix[1].start_lba, 4);
        assert_eq!(prefix[1].sector_count, 1);
    }

    #[test]
    fn zone_block_zeroes_only_zone_and_reads_the_rest() {
        let (mut source, sector_size) = patterned_source(16, &[]);
        let zones = vec![SimulatedBadZone {
            start_lba: 6,
            count: 2,
            recoverable_on_retry: false,
            reason: "zona de prueba".to_string(),
        }];
        let mut out = std::io::Cursor::new(vec![0u8; (16 * sector_size) as usize]);
        let mut runs = Vec::new();

        let recovered = image_block_with_zones(
            &mut source,
            &mut out,
            0,
            16,
            sector_size,
            "TEST_READ",
            2,
            false,
            &zones,
            &mut runs,
        )
        .expect("lectura de bloque con zonas");

        assert_eq!(recovered, 14);
        let buffer = out.into_inner();
        assert!(buffer[6 * 512..8 * 512].iter().all(|&b| b == 0));
        assert!(buffer[5 * 512..6 * 512].iter().any(|&b| b != 0));
        assert!(buffer[8 * 512..9 * 512].iter().any(|&b| b != 0));
        assert!(runs
            .iter()
            .any(|run| run.status == SectorRunStatus::BAD_SECTOR && run.start_lba == 6));
    }

    /// Una desconexión del origen debe abortar, no rellenar el resto con ceros.
    struct DisconnectingSource;

    impl ImagingSource for DisconnectingSource {
        fn read_sectors_labeled(
            &mut self,
            _lba: u64,
            _count: u32,
            _operation_label: &str,
            _level: i64,
        ) -> EngineResult<Vec<u8>> {
            Err(EngineError::from(std::io::Error::from_raw_os_error(1167)))
        }
    }

    #[test]
    fn image_recovery_aborts_when_device_disconnects() {
        let mut source = DisconnectingSource;
        let mut out = std::io::Cursor::new(vec![0u8; 8 * 512]);
        let mut runs = Vec::new();

        let err = image_range_with_recovery(
            &mut source,
            &mut out,
            0,
            8,
            512,
            "TEST_READ",
            2,
            false,
            &mut runs,
        )
        .expect_err("una desconexión debe propagarse");

        assert!(err.is_device_gone());
        assert!(
            runs.is_empty(),
            "no debe marcar sectores falsos como leídos"
        );
    }

    fn sample_device(model: &str, serial: &str, capacity: u64) -> DiskDevice {
        DiskDevice {
            id: None,
            device_id: "dev-test".to_string(),
            display_name: model.to_string(),
            model: model.to_string(),
            serial_number: serial.to_string(),
            interface_type: DeviceInterfaceType::SataHdd,
            capacity_bytes: capacity,
            sector_size: 512,
            total_sectors: capacity / 512,
            source_path: r"\\.\PhysicalDrive9".to_string(),
            is_sample_lab_image: false,
            is_read_only_verified: true,
            is_system_block_device: None,
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: String::new(),
        }
    }

    #[test]
    fn resume_identity_rejects_other_device_or_size() {
        let device_a = sample_device("Disk A", "SN-A", 1_048_576);
        let record = make_image_record(
            "ses-test",
            &device_a,
            "/tmp/a.img",
            "a.img",
            "a.map.json",
            device_a.total_sectors,
            512,
            64,
            ImageMode::Level2Fast,
            vec!["FAST_FORWARD".to_string()],
            Vec::new(),
            "src".to_string(),
            String::new(),
            0,
            "2026-12-04T00:00:00Z",
        );

        assert!(
            ensure_record_matches_device(&record, &device_a, device_a.total_sectors, 512).is_ok()
        );

        let device_b = sample_device("Disk B", "SN-B", 1_048_576);
        assert!(
            ensure_record_matches_device(&record, &device_b, device_b.total_sectors, 512).is_err()
        );

        let device_same_id_other_size = sample_device("Disk A", "SN-A", 2_097_152);
        assert!(ensure_record_matches_device(
            &record,
            &device_same_id_other_size,
            device_same_id_other_size.total_sectors,
            512
        )
        .is_err());
    }

    #[test]
    fn sector_budget_expires_after_limit() {
        // Un instante muy anterior agota el presupuesto; uno actual no.
        let old = std::time::Instant::now() - std::time::Duration::from_secs(120);
        assert!(sector_budget_exhausted(old));
        assert!(!sector_budget_exhausted(std::time::Instant::now()));
    }

    #[test]
    fn filesystem_file_size_limits() {
        assert_eq!(max_single_file_bytes("FAT32"), Some(4_294_967_295));
        assert_eq!(max_single_file_bytes("fat"), Some(2_147_483_647));
        assert_eq!(max_single_file_bytes("FAT16"), Some(2_147_483_647));
        // Sin límite práctico: no debe bloquear imágenes grandes.
        assert_eq!(max_single_file_bytes("exFAT"), None);
        assert_eq!(max_single_file_bytes("NTFS"), None);
        assert_eq!(max_single_file_bytes("ReFS"), None);
    }

    #[test]
    fn fast_image_resumes_without_rewriting_confirmed_prefix() {
        let root = std::env::temp_dir().join(format!(
            "zainder-resume-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let source_dir = root.join("src");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        let sector_size = 512u64;
        let total_sectors = 2048u64; // 1 MiB
        let mut data = vec![0u8; (total_sectors * sector_size) as usize];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let source_path = source_dir.join("source.img");
        std::fs::write(&source_path, &data).unwrap();

        let device = DiskDevice {
            id: None,
            device_id: "dev-resume".to_string(),
            display_name: "Resume Test".to_string(),
            model: "Test Model".to_string(),
            serial_number: "SN-RESUME".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total_sectors * sector_size,
            sector_size,
            total_sectors,
            source_path: source_path.to_string_lossy().to_string(),
            is_sample_lab_image: false,
            is_read_only_verified: true,
            is_system_block_device: None,
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: String::new(),
        };

        let out_str = out_dir.to_string_lossy().to_string();
        let no_progress = |_: EngineProgressEvent| {};

        let first = acquire_fast_image_operation(
            "ses-resume",
            &device,
            None,
            Some(8),
            Some(&out_str),
            None,
            &no_progress,
        )
        .expect("imagen completa");
        assert_eq!(first.image_record.recovered_sectors, total_sectors);

        // Simula un corte a mitad: imagen y mapa solo cubren la primera mitad.
        let image_path = out_dir.join("imagen_sector_guard.img");
        let map_path = out_dir.join("imagen_sector_guard.map.json");
        let half = total_sectors / 2;
        let boundary = (half * sector_size) as usize;

        let mut truncated = first.image_record.clone();
        truncated.runs = vec![SectorMapRun {
            start_lba: 0,
            sector_count: half,
            status: SectorRunStatus::RECOVERED,
            attempts: 1,
            last_error: None,
        }];
        truncated.recovered_sectors = half;
        truncated.pending_sectors = total_sectors - half;
        truncated.image_sha256 = String::new();
        std::fs::write(&map_path, serde_json::to_string_pretty(&truncated).unwrap()).unwrap();

        // Corrompe el prefijo "confirmado" para probar que NO se reescribe.
        {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&image_path)
                .unwrap();
            file.seek(SeekFrom::Start(0)).unwrap();
            file.write_all(&vec![0xAAu8; boundary]).unwrap();
            file.set_len(half * sector_size).unwrap();
        }

        let second = acquire_fast_image_operation(
            "ses-resume",
            &device,
            None,
            Some(8),
            Some(&out_str),
            None,
            &no_progress,
        )
        .expect("reanudar imagen");

        let image_bytes = std::fs::read(&image_path).unwrap();
        assert!(
            image_bytes[..boundary].iter().all(|&b| b == 0xAA),
            "el prefijo ya confirmado no debe reescribirse al reanudar"
        );
        assert_eq!(
            &image_bytes[boundary..],
            &data[boundary..],
            "la parte reanudada debe copiarse del origen"
        );
        assert_eq!(second.image_record.recovered_sectors, total_sectors);

        let final_map: DiskImageRecord =
            serde_json::from_str(&std::fs::read_to_string(&map_path).unwrap()).unwrap();
        assert_eq!(
            compute_covered_sectors(&final_map.runs, total_sectors),
            total_sectors
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn deep_retry_repairs_truncated_clone_even_if_map_claims_complete() {
        let root = std::env::temp_dir().join(format!(
            "zainder-deep-resume-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let source_dir = root.join("src");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        let sector_size = 512u64;
        let total_sectors = 2048u64; // 1 MiB
        let mut data = vec![0u8; (total_sectors * sector_size) as usize];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        let source_path = source_dir.join("source.img");
        std::fs::write(&source_path, &data).unwrap();

        let device = DiskDevice {
            id: None,
            device_id: "dev-deep-resume".to_string(),
            display_name: "Deep Resume Test".to_string(),
            model: "Test Model".to_string(),
            serial_number: "SN-DEEP-RESUME".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total_sectors * sector_size,
            sector_size,
            total_sectors,
            source_path: source_path.to_string_lossy().to_string(),
            is_sample_lab_image: false,
            is_read_only_verified: true,
            is_system_block_device: None,
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: String::new(),
        };

        let out_str = out_dir.to_string_lossy().to_string();
        let no_progress = |_: EngineProgressEvent| {};
        acquire_fast_image_operation(
            "ses-deep-resume",
            &device,
            None,
            Some(8),
            Some(&out_str),
            None,
            &no_progress,
        )
        .expect("imagen completa");

        // El mapa afirma que todo está cubierto, pero el archivo se truncó a la
        // mitad (p. ej. pérdida externa del archivo). El Nivel 3 debe detectarlo
        // y completar el clon antes de refinar.
        let image_path = out_dir.join("imagen_sector_guard.img");
        let half = total_sectors / 2;
        {
            let file = std::fs::OpenOptions::new()
                .write(true)
                .open(&image_path)
                .unwrap();
            file.set_len(half * sector_size).unwrap();
        }

        let result = deep_retry_image_operation(
            "ses-deep-resume",
            &device,
            None,
            Some(1),
            Some(true),
            Some(false),
            Some(&out_str),
            None,
            &no_progress,
        )
        .expect("refinar imagen");

        assert_eq!(result.image_record.recovered_sectors, total_sectors);
        let image_bytes = std::fs::read(&image_path).unwrap();
        assert_eq!(
            image_bytes.len(),
            data.len(),
            "el clon truncado debe completarse antes de refinar"
        );
        assert_eq!(image_bytes, data, "el clon debe coincidir con el origen");

        let _ = std::fs::remove_dir_all(&root);
    }

    /// Prueba **opt-in** con un archivo sparse de más de 4 GiB. Comprueba que
    /// el imaging usa offsets de 64 bits (no trunca a 4 GiB), copia los
    /// marcadores situados en el último sector y produce un clon idéntico
    /// (SHA-256 de extremo a extremo).
    ///
    /// No se ejecuta por defecto: necesita ~4,3 GiB libres y lee/escribe varios
    /// GiB. Ejecutar con:
    ///
    /// ```text
    /// cargo test --release sparse_image_over_4gib -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "requiere ~4,3 GiB libres y escribe varios GiB"]
    fn sparse_image_over_4gib_roundtrips_and_hashes() {
        use std::io::Read;

        let sector_size = 512u64;
        // 4 GiB + 1 MiB: supera tanto el límite de 32 bits como el tamaño
        // máximo de archivo de FAT32 (4 GiB − 1).
        let total_bytes = (4u64 * 1024 * 1024 * 1024) + (1024 * 1024);
        let total_sectors = total_bytes / sector_size;
        assert!(total_bytes > u32::MAX as u64);
        assert!(total_bytes > max_single_file_bytes("FAT32").unwrap_or(u64::MAX));

        let root = std::env::temp_dir().join(format!(
            "zainder-sparse-4g-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        let source_dir = root.join("src");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&source_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        let source_path = source_dir.join("sparse_source.img");
        // Offset lógico grande sin escribir 4 GiB: el resto queda a cero.
        {
            let file = std::fs::File::create(&source_path).unwrap();
            file.set_len(total_bytes).unwrap();
        }

        // Marcadores distinguibles en el primer sector, la mitad y el último.
        let markers: [(u64, u8); 3] = [
            (0, 0xA1),
            (total_sectors / 2, 0xA2),
            (total_sectors - 1, 0xA3),
        ];
        for (lba, byte) in markers {
            let mut file = std::fs::OpenOptions::new()
                .write(true)
                .open(&source_path)
                .unwrap();
            file.seek(SeekFrom::Start(lba * sector_size)).unwrap();
            file.write_all(&vec![byte; sector_size as usize]).unwrap();
            file.sync_all().unwrap();
        }

        let device = DiskDevice {
            id: None,
            device_id: "dev-sparse-4g".to_string(),
            display_name: "Sparse >4GiB Test".to_string(),
            model: "Test Model".to_string(),
            serial_number: "SN-SPARSE-4G".to_string(),
            interface_type: DeviceInterfaceType::RawImage,
            capacity_bytes: total_bytes,
            sector_size,
            total_sectors,
            source_path: source_path.to_string_lossy().to_string(),
            is_sample_lab_image: false,
            is_read_only_verified: true,
            is_system_block_device: None,
            mount_point: None,
            read_only_access_note: None,
            source_sha256: None,
            description: String::new(),
        };

        let out_str = out_dir.to_string_lossy().to_string();
        let no_progress = |_: EngineProgressEvent| {};
        let result = acquire_fast_image_operation(
            "ses-sparse-4g",
            &device,
            None,
            Some(256),
            Some(&out_str),
            None,
            &no_progress,
        )
        .expect("imagen de un archivo sparse > 4 GiB");

        assert_eq!(result.image_record.recovered_sectors, total_sectors);
        assert_eq!(result.image_record.pending_sectors, 0);

        let image_path = out_dir.join("imagen_sector_guard.img");
        let image_len = std::fs::metadata(&image_path).unwrap().len();
        assert_eq!(
            image_len, total_bytes,
            "la imagen no debe truncarse al límite de 4 GiB"
        );

        // Lee solo los sectores marcados (no carga 4 GiB en memoria).
        for (lba, byte) in markers {
            let mut file = std::fs::File::open(&image_path).unwrap();
            file.seek(SeekFrom::Start(lba * sector_size)).unwrap();
            let mut buf = vec![0u8; sector_size as usize];
            file.read_exact(&mut buf).unwrap();
            assert!(
                buf.iter().all(|&b| b == byte),
                "el marcador del LBA {lba} no se copió correctamente"
            );
        }

        // Integridad completa: origen sparse y clon deben coincidir.
        let source_hash = crate::util::sha256_file(&source_path).unwrap();
        let image_hash = crate::util::sha256_file(&image_path).unwrap();
        assert_eq!(
            source_hash, image_hash,
            "el clon debe ser idéntico al origen sparse"
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn iso_bmff_brand_classification_prefers_avif_and_reads_compatible_brands() {
        fn ftyp_bytes(major: &[u8; 4], compatible: &[&[u8; 4]]) -> Vec<u8> {
            let size = (16 + compatible.len() * 4) as u32;
            let mut out = size.to_be_bytes().to_vec();
            out.extend_from_slice(b"ftyp");
            out.extend_from_slice(major);
            out.extend_from_slice(&[0u8; 4]);
            for brand in compatible {
                out.extend_from_slice(*brand);
            }
            out
        }

        let heic = ftyp_bytes(b"heic", &[b"mif1", b"heic"]);
        assert_eq!(classify_iso_bmff(&heic, 0), IsoBmffKind::Heic);

        // Major genérico `mif1`, pero compatible `avif`: debe ganar AVIF.
        let avif = ftyp_bytes(b"mif1", &[b"avif", b"mif1"]);
        assert_eq!(classify_iso_bmff(&avif, 0), IsoBmffKind::Avif);

        let mp4 = ftyp_bytes(b"isom", &[b"isom", b"mp41"]);
        assert_eq!(classify_iso_bmff(&mp4, 0), IsoBmffKind::Mp4);
    }
}
