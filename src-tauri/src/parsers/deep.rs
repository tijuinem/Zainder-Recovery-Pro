//! Puerto de server/engine/parsers/deepRecovery.ts — escáner profundo de
//! particiones perdidas y registros $MFT huérfanos (estilo DMDE/TestDisk).
//!
//! Dependencias contra firmas del SPEC (los módulos se portan en paralelo):
//! - `crate::read_only::ReadOnlyBlockDevice` (campos pub file_path/size_bytes/
//!   sector_size/total_sectors; read_at devuelve bytes leídos reales).
//! - `crate::parsers::partitions::probe_filesystem_signature(device, start_lba)
//!   -> EngineResult<FilesystemSignatureProbe>` con
//!   `FilesystemSignatureProbe { filesystem_type, volume_label, is_encrypted, warnings,
//!   volume_geometry }` (la forma exacta del struct la define partitions.rs).
//! - `crate::db::{get_db, replace_session_analysis, append_audit_logs}`.

use std::collections::HashSet;

use crate::contract::{
    AuditStatus, DataRunExtent, DeepScanResult, FilesystemType, LostPartitionCandidate,
    PartitionInfo, PartitionScheme, RecoveredFileEntry, RecoveryConfidence,
};
use crate::error::EngineResult;
use crate::parsers::partitions::{probe_filesystem_signature, FilesystemSignatureProbe};
use crate::read_only::ReadOnlyBlockDevice;
use crate::util::base64_encode;

const SIXTEEN_MIB: u64 = 16 * 1024 * 1024;
const MFT_RECORD_SIZE: usize = 1024;
const MAX_ORPHAN_STEP_GUARD: usize = 256;
const MAX_ATTR_GUARD: usize = 32;

/// Resultado de scanRawMftOrphans (equivalente TS `{orphanFiles, warnings}`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RawMftOrphanScan {
    pub orphan_files: Vec<RecoveredFileEntry>,
    pub warnings: Vec<String>,
}

/// Firma pública del SPEC: devuelve sólo los candidatos.
/// Para el merge completo usa `scan_lost_partitions_with_recovery`.
#[allow(dead_code)] // firma del SPEC; la operación usa la variante _with_recovery
pub fn scan_lost_partitions(
    device: &mut ReadOnlyBlockDevice,
    existing_partitions: &[PartitionInfo],
) -> EngineResult<Vec<LostPartitionCandidate>> {
    let (candidates, _recovered) = scan_lost_partitions_with_recovery(device, existing_partitions)?;
    Ok(candidates)
}

/// Equivalente completo del TS `scanLostPartitions`
/// (`{candidates, recoveredPartitions}`).
pub fn scan_lost_partitions_with_recovery(
    device: &mut ReadOnlyBlockDevice,
    existing_partitions: &[PartitionInfo],
) -> EngineResult<(Vec<LostPartitionCandidate>, Vec<PartitionInfo>)> {
    let mut candidates: Vec<LostPartitionCandidate> = Vec::new();
    let mut recovered_partitions: Vec<PartitionInfo> = Vec::new();

    let mapped_start_lbas: HashSet<u64> = existing_partitions.iter().map(|p| p.start_lba).collect();
    let mut seen_start_lbas: HashSet<u64> = HashSet::new();

    let sector_size = device.sector_size;
    if sector_size == 0 {
        return Ok((candidates, recovered_partitions));
    }

    let max_scan_bytes = device.size_bytes.min(SIXTEEN_MIB);
    let buf = device.read_bytes_labeled(0, max_scan_bytes, "DEEP_SCAN_LOST_PARTITIONS", 4)?;

    let total_scan_sectors = buf.len() / sector_size as usize;

    let mut next_partition_index: i64 = existing_partitions
        .iter()
        .map(|p| p.partition_index)
        .max()
        .map(|m| m + 1)
        .unwrap_or(0);

    let mut lba: u64 = 0;
    while lba < total_scan_sectors as u64 {
        let off = (lba as usize) * (sector_size as usize);
        if off + 512 > buf.len() {
            break;
        }

        let looks_like_ntfs = &buf[off + 3..off + 11] == b"NTFS    ";
        let looks_like_exfat = &buf[off + 3..off + 11] == b"EXFAT   ";
        let looks_like_bitlocker = &buf[off + 3..off + 11] == b"-FVE-FS-";
        let fat32_label = &buf[off + 82..off + 90] == b"FAT32   ";
        let boot_sig = read_u16_le(&buf, off + 510);
        let looks_like_fat32 = fat32_label && boot_sig == 0xaa55;

        if !looks_like_ntfs && !looks_like_exfat && !looks_like_bitlocker && !looks_like_fat32 {
            lba += 1;
            continue;
        }

        let mut candidate_start_lba = lba;
        let estimated_sectors: u64;
        let mut is_backup_boot = false;

        if looks_like_ntfs {
            let bps = read_u16_le(&buf, off + 11);
            let spc = buf[off + 13];
            let total_vol_sectors = read_u64_le(&buf, off + 40);
            let valid_bps = [512u64, 1024, 2048, 4096].contains(&u64::from(bps));
            let valid_spc = spc != 0 && (spc & (spc.wrapping_sub(1))) == 0;
            if !valid_bps || !valid_spc {
                lba += 1;
                continue;
            }
            let remaining = device.total_sectors.saturating_sub(lba);
            estimated_sectors = 1u64.max(total_vol_sectors.saturating_add(1).min(remaining));

            // Comprobar si es el sector $Boot NTFS espejo al final de un volumen.
            if total_vol_sectors > 16 {
                if let Some(potential_start) = lba.checked_sub(total_vol_sectors) {
                    let primary = probe_filesystem_signature(device, potential_start)?;
                    if primary.filesystem_type == FilesystemType::Ntfs {
                        is_backup_boot = true;
                        candidate_start_lba = potential_start;
                    }
                }
            }
        } else if looks_like_fat32 {
            let total_fat_sec = {
                let t32 = u64::from(read_u32_le(&buf, off + 32));
                if t32 != 0 {
                    t32
                } else {
                    u64::from(read_u16_le(&buf, off + 19))
                }
            };
            let remaining = device.total_sectors.saturating_sub(lba);
            let span = if total_fat_sec != 0 {
                total_fat_sec
            } else {
                remaining
            };
            estimated_sectors = 1u64.max(span.min(remaining));
        } else if looks_like_exfat {
            let vol_len = read_u64_le(&buf, off + 72);
            let remaining = device.total_sectors.saturating_sub(lba);
            let span = if vol_len != 0 { vol_len } else { remaining };
            estimated_sectors = 1u64.max(span.min(remaining));
        } else {
            // BitLocker
            let remaining = device.total_sectors.saturating_sub(lba);
            estimated_sectors = 1u64.max(remaining);
        }

        if seen_start_lbas.contains(&candidate_start_lba) {
            lba += 1;
            continue;
        }
        seen_start_lbas.insert(candidate_start_lba);

        let already_mapped = mapped_start_lbas.contains(&candidate_start_lba);
        let probe: FilesystemSignatureProbe =
            probe_filesystem_signature(device, candidate_start_lba)?;
        if probe.filesystem_type == FilesystemType::Raw {
            lba += 1;
            continue;
        }

        let fs_label = filesystem_type_label(probe.filesystem_type);
        let confidence = if is_backup_boot {
            RecoveryConfidence::MEDIA
        } else {
            RecoveryConfidence::ALTA
        };

        let detail = if already_mapped {
            format!("Ya registrada en la tabla MBR/GPT (LBA {candidate_start_lba}).")
        } else if is_backup_boot {
            format!(
                "Detectada por espejo $Boot NTFS en LBA {lba} -> inicio reconstruido en LBA {candidate_start_lba}."
            )
        } else {
            format!("Cabecera {fs_label} huérfana localizada en LBA {candidate_start_lba} fuera de MBR/GPT.")
        };

        candidates.push(LostPartitionCandidate {
            start_lba: candidate_start_lba,
            estimated_sectors,
            size_bytes: estimated_sectors.saturating_mul(sector_size),
            filesystem_type: probe.filesystem_type,
            volume_label: if probe.volume_label.is_empty() {
                format!("Partición {fs_label}")
            } else {
                probe.volume_label.clone()
            },
            is_backup_boot_sector: is_backup_boot,
            already_mapped,
            confidence,
            detail,
        });

        if !already_mapped {
            let mut parse_warnings = vec![format!(
                "Localizada mediante búsqueda profunda de cabeceras VBR en LBA {candidate_start_lba}."
            )];
            parse_warnings.extend(probe.warnings.iter().cloned());

            recovered_partitions.push(PartitionInfo {
                id: None,
                partition_index: next_partition_index,
                scheme: PartitionScheme::SUPERFLOPPY,
                start_lba: candidate_start_lba,
                sector_count: estimated_sectors,
                size_bytes: estimated_sectors.saturating_mul(sector_size),
                type_code: "LOST_VBR_SCAN".to_string(),
                type_description: format!("Partición perdida reconstruida ({fs_label})"),
                filesystem_type: probe.filesystem_type,
                volume_label: if probe.volume_label.is_empty() {
                    format!("Rescatada_{fs_label}")
                } else {
                    probe.volume_label.clone()
                },
                is_bootable: false,
                is_encrypted: probe.is_encrypted,
                parse_warnings,
                volume_geometry: probe.volume_geometry.clone(),
            });
            next_partition_index += 1;
        }

        lba += 1;
    }

    Ok((candidates, recovered_partitions))
}

/// Equivalente del TS `scanRawMftOrphans`
/// (`{orphanFiles, warnings}`).
pub fn scan_raw_mft_orphans(
    device: &mut ReadOnlyBlockDevice,
    partitions: &[PartitionInfo],
    existing_files: &[RecoveredFileEntry],
) -> EngineResult<RawMftOrphanScan> {
    let mut orphan_files: Vec<RecoveredFileEntry> = Vec::new();

    let mut known_keys: HashSet<String> = existing_files
        .iter()
        .map(|f| format!("{}:{}", f.partition_index, f.record_id))
        .collect();
    let mut existing_names: HashSet<String> = existing_files
        .iter()
        .map(|f| format!("{}:{}", f.name, f.size_bytes))
        .collect();

    let ntfs_parts: Vec<&PartitionInfo> = partitions
        .iter()
        .filter(|p| p.filesystem_type == FilesystemType::Ntfs)
        .collect();

    let sector_size = device.sector_size;
    let max_bytes = device.size_bytes.min(SIXTEEN_MIB);
    let mut scan_warnings: Vec<String> = Vec::new();
    if device.size_bytes > max_bytes {
        scan_warnings.push(format!(
            "Escaneo crudo de $MFT limitado a los primeros {} MiB del origen; pueden existir registros huérfanos más allá de ese punto.",
            max_bytes / (1024 * 1024)
        ));
    }
    let buf = device.read_bytes_labeled(0, max_bytes, "DEEP_SCAN_RAW_MFT", 4)?;

    let mut seen_offsets: HashSet<usize> = HashSet::new();

    let mut off: usize = 0;
    while off + MFT_RECORD_SIZE <= buf.len() {
        if &buf[off..off + 4] != b"FILE" {
            off += 512;
            continue;
        }
        if seen_offsets.contains(&off) {
            off += 512;
            continue;
        }

        let mut rec: [u8; MFT_RECORD_SIZE] = [0u8; MFT_RECORD_SIZE];
        rec.copy_from_slice(&buf[off..off + MFT_RECORD_SIZE]);
        if !apply_usa_fixup_safe(&mut rec, sector_size) {
            off += 512;
            continue;
        }

        let rec_no = read_u32_le(&rec, 44);
        if rec_no < 12 {
            off += 512;
            continue;
        }

        let current_lba = (off as u64) / sector_size.max(1);
        // Asociar el registro a su partición anfitriona si cae dentro de una.
        let host_part: Option<&PartitionInfo> = ntfs_parts
            .iter()
            .copied()
            .find(|p| {
                current_lba >= p.start_lba
                    && current_lba < p.start_lba.saturating_add(p.sector_count)
            })
            .or_else(|| ntfs_parts.first().copied());
        let part_index = host_part.map(|p| p.partition_index).unwrap_or(0);

        if known_keys.contains(&format!("{part_index}:MFT#{rec_no}")) {
            off += 512;
            continue;
        }

        let part_base_byte = host_part
            .map(|p| p.start_lba.saturating_mul(sector_size))
            .unwrap_or(0);
        let bytes_per_cluster = host_part
            .and_then(|p| p.volume_geometry.as_ref())
            .map(|g| g.bytes_per_cluster)
            .unwrap_or(4096);

        let flags = read_u16_le(&rec, 22);
        let is_in_use = (flags & 0x01) != 0;
        let is_directory = (flags & 0x02) != 0;

        let mut attr_offset = read_u16_le(&rec, 20) as usize;
        if !(42..MFT_RECORD_SIZE).contains(&attr_offset) {
            off += 512;
            continue;
        }

        let mut name = String::new();
        let mut parent_ref: u64 = 5;
        let mut size_bytes: u64 = 0;
        let mut is_resident = true;
        let mut data_runs: Vec<DataRunExtent> = Vec::new();
        let mut resident_base64: Option<String> = None;

        let mut guard = 0usize;
        while attr_offset + 8 <= MFT_RECORD_SIZE && guard < MAX_ATTR_GUARD {
            guard += 1;
            let attr_type = read_u32_le(&rec, attr_offset);
            if attr_type == 0xFFFF_FFFF {
                break;
            }
            let attr_len = read_u32_le(&rec, attr_offset + 4) as usize;
            if attr_len < 16 || attr_offset + attr_len > MFT_RECORD_SIZE {
                break;
            }
            let non_resident = rec.get(attr_offset + 8).copied().unwrap_or(0);
            let name_len = rec.get(attr_offset + 9).copied().unwrap_or(0);

            if attr_type == 0x30 && non_resident == 0 {
                let content_off = attr_offset + read_u16_le(&rec, attr_offset + 20) as usize;
                if content_off + 66 <= attr_offset + attr_len {
                    parent_ref = u64::from(read_u32_le(&rec, content_off));
                    let chars = rec.get(content_off + 64).copied().unwrap_or(0) as usize;
                    let byte_len = chars * 2;
                    if content_off + 66 + byte_len <= attr_offset + attr_len {
                        name =
                            utf16le_to_string(&rec[content_off + 66..content_off + 66 + byte_len]);
                    }
                    if size_bytes == 0 && !is_directory {
                        size_bytes = read_u64_le(&rec, content_off + 48);
                    }
                }
            } else if attr_type == 0x80 && name_len == 0 {
                if non_resident == 0 {
                    let content_len = read_u32_le(&rec, attr_offset + 16) as usize;
                    let content_off = attr_offset + read_u16_le(&rec, attr_offset + 20) as usize;
                    if content_off + content_len <= attr_offset + attr_len {
                        is_resident = true;
                        size_bytes = content_len as u64;
                        resident_base64 =
                            Some(base64_encode(&rec[content_off..content_off + content_len]));
                    }
                } else if attr_offset + 56 <= attr_offset + attr_len {
                    is_resident = false;
                    size_bytes = read_u64_le(&rec, attr_offset + 48);
                    let run_off = read_u16_le(&rec, attr_offset + 32) as usize;
                    if attr_offset + run_off < attr_offset + attr_len {
                        data_runs = decode_data_runs_bounded(
                            &rec[attr_offset + run_off..attr_offset + attr_len],
                            part_base_byte,
                            bytes_per_cluster,
                            device.size_bytes,
                        );
                    }
                }
            }
            attr_offset += attr_len;
        }

        if name.is_empty() || name.starts_with('$') {
            off += 512;
            continue;
        }
        if existing_names.contains(&format!("{name}:{size_bytes}")) {
            off += 512;
            continue;
        }

        seen_offsets.insert(off);
        known_keys.insert(format!("{part_index}:MFT#{rec_no}"));
        existing_names.insert(format!("{name}:{size_bytes}"));

        let recovery_confidence = if is_resident && resident_base64.is_some() {
            RecoveryConfidence::ALTA
        } else if !data_runs.is_empty() {
            RecoveryConfidence::MEDIA
        } else {
            RecoveryConfidence::NULA
        };

        orphan_files.push(RecoveredFileEntry {
            id: None,
            partition_index: part_index,
            filesystem_type: FilesystemType::Ntfs,
            record_id: format!("ORPHAN_MFT#{rec_no}_LBA{current_lba}"),
            parent_record_id: format!("MFT#{parent_ref}"),
            name: name.clone(),
            full_path: format!("/__MFT_Huerfanos/{name}"),
            is_directory,
            is_deleted: !is_in_use,
            size_bytes: if is_directory { 0 } else { size_bytes },
            created_utc: None,
            modified_utc: None,
            recovery_confidence,
            confidence_reason: format!(
                "Registro FILE huérfano rescatado mediante escaneo crudo de sectores (LBA {current_lba})."
            ),
            is_resident,
            data_runs,
            resident_base64,
            warnings: vec![format!(
                "Recuperado fuera de $MFT principal (escaneo crudo LBA {current_lba})."
            )],
            category: None,
            detected_signature_mismatch: None,
        });

        off += 512;
    }

    Ok(RawMftOrphanScan {
        orphan_files,
        warnings: scan_warnings,
    })
}

/// Equivalente 1:1 del TS `performDeepPartitionAndMftScan`: escanea y devuelve
/// el resultado; la persistencia/auditoría de sesión la hace la capa API.
#[derive(Debug, Clone)]
pub struct DeepScanFullResult {
    pub deep_scan: DeepScanResult,
    pub merged_partitions: Vec<PartitionInfo>,
    pub new_orphan_files: Vec<RecoveredFileEntry>,
}

pub fn perform_deep_partition_and_mft_scan(
    device: &mut ReadOnlyBlockDevice,
    existing_partitions: &[PartitionInfo],
    existing_files: &[RecoveredFileEntry],
) -> EngineResult<DeepScanFullResult> {
    let (candidates, recovered_partitions) =
        scan_lost_partitions_with_recovery(device, existing_partitions)?;

    let mut merged_partitions = existing_partitions.to_vec();
    merged_partitions.extend(recovered_partitions.iter().cloned());

    let orphan_scan = scan_raw_mft_orphans(device, &merged_partitions, existing_files)?;

    let audited_bytes = device.size_bytes.min(SIXTEEN_MIB);
    device.record_audit(
        4,
        "DEEP_PARTITION_MFT_SCAN",
        0,
        audited_bytes,
        AuditStatus::Ok,
        &format!(
            "Escaneo profundo: {} partición(es) perdida(s) detectada(s), {} entrada(s) MFT huérfana(s).",
            recovered_partitions.len(),
            orphan_scan.orphan_files.len()
        ),
    );

    Ok(DeepScanFullResult {
        deep_scan: DeepScanResult {
            lost_partitions: candidates,
            orphan_mft_count: orphan_scan.orphan_files.len() as u64,
            imported_partitions_count: recovered_partitions.len() as u64,
            imported_files_count: orphan_scan.orphan_files.len() as u64,
            warnings: orphan_scan.warnings,
        },
        merged_partitions,
        new_orphan_files: orphan_scan.orphan_files,
    })
}

// ---------------------------------------------------------------------------
// Helpers privados (equivalentes a las funciones internas del TS).
// ---------------------------------------------------------------------------

/// `applyUsaFixupSafe`: aplica (o valida) el update-sequence-array del registro.
fn apply_usa_fixup_safe(record: &mut [u8], bytes_per_sector: u64) -> bool {
    if record.len() < 48 {
        return false;
    }
    let usa_offset = read_u16_le(record, 4) as usize;
    let usa_count = read_u16_le(record, 6) as usize;
    if usa_count < 2 || usa_offset < 42 || usa_offset + usa_count * 2 > record.len() {
        return false;
    }
    let usn = read_u16_le(record, usa_offset);
    let sector_count = usa_count - 1;
    for s in 0..sector_count {
        let end_off: i64 = ((s as i64 + 1) * bytes_per_sector as i64) - 2;
        if end_off < 0 {
            break;
        }
        let end_off = end_off as usize;
        if end_off + 2 > record.len() {
            break;
        }
        if read_u16_le(record, end_off) != usn {
            return false;
        }
        let replacement = read_u16_le(record, usa_offset + 2 + s * 2);
        record[end_off..end_off + 2].copy_from_slice(&replacement.to_le_bytes());
    }
    true
}

/// `decodeDataRunsBounded`: decodifica data runs NTFS con topes defensivos.
fn decode_data_runs_bounded(
    run_bytes: &[u8],
    base_byte_offset: u64,
    bytes_per_cluster: u64,
    max_device_bytes: u64,
) -> Vec<DataRunExtent> {
    let mut runs: Vec<DataRunExtent> = Vec::new();
    let mut pos: usize = 0;
    let mut prev_lcn: i128 = 0;
    let mut guard = 0usize;
    while pos < run_bytes.len() && guard < MAX_ORPHAN_STEP_GUARD {
        guard += 1;
        let header = run_bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0f) as usize;
        let off_size = ((header >> 4) & 0x0f) as usize;
        if len_size == 0
            || len_size > 8
            || off_size > 8
            || pos + len_size + off_size > run_bytes.len()
        {
            break;
        }
        let mut count: u64 = 0;
        for i in 0..len_size {
            count = count.wrapping_add((run_bytes[pos] as u64) << (8 * i));
            pos += 1;
        }
        let mut delta: i128 = 0;
        for i in 0..off_size {
            delta |= (run_bytes[pos] as i128) << (8 * i);
            pos += 1;
        }
        if off_size > 0 {
            // Valor con signo little-endian: si el bit alto está a 1, extender.
            let sign_threshold = 1i128 << (8 * (off_size - 1) + 7);
            if delta >= sign_threshold {
                delta -= 1i128 << (8 * off_size);
            }
        }
        if off_size == 0 {
            continue;
        }
        let lcn: i128 = prev_lcn + delta;
        prev_lcn = lcn;
        if lcn < 0 || count == 0 {
            break;
        }
        let byte_offset = base_byte_offset as u128 + (lcn as u128) * (bytes_per_cluster as u128);
        let byte_length = (count as u128) * (bytes_per_cluster as u128);
        if byte_offset + byte_length > max_device_bytes as u128 {
            break;
        }
        runs.push(DataRunExtent {
            lcn: lcn as u64,
            cluster_count: count,
            byte_offset: byte_offset as u64,
            byte_length: byte_length as u64,
            is_sparse: false,
            is_compressed: false,
        });
    }
    runs
}

fn filesystem_type_label(t: FilesystemType) -> &'static str {
    match t {
        FilesystemType::Ntfs => "NTFS",
        FilesystemType::Fat32 => "FAT32",
        FilesystemType::Exfat => "EXFAT",
        FilesystemType::Bitlocker => "BITLOCKER",
        FilesystemType::Raw => "RAW",
        FilesystemType::Unknown => "UNKNOWN",
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    if off + 2 > buf.len() {
        return 0;
    }
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    if off + 4 > buf.len() {
        return 0;
    }
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn read_u64_le(buf: &[u8], off: usize) -> u64 {
    if off + 8 > buf.len() {
        return 0;
    }
    u64::from_le_bytes([
        buf[off],
        buf[off + 1],
        buf[off + 2],
        buf[off + 3],
        buf[off + 4],
        buf[off + 5],
        buf[off + 6],
        buf[off + 7],
    ])
}

fn utf16le_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_only::OpenOptions;

    #[test]
    fn raw_mft_scan_reports_when_source_exceeds_the_sixteen_mib_window() {
        let dir = std::env::temp_dir().join(format!(
            "zainder-deep-mft-window-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("directorio temporal");
        let path = dir.join("deep.img");
        // Un byte más que la ventana de escaneo: el aviso debe aparecer.
        let size = SIXTEEN_MIB + 1;
        std::fs::write(&path, vec![0u8; size as usize]).expect("escribir imagen");

        let opts = OpenOptions {
            sector_size: Some(512),
            known_size_bytes: Some(size),
            session_id: "deep-mft-window".to_string(),
            target_label: "deep-mft-window".to_string(),
            audit_sink_to_db: false,
        };
        let mut device =
            ReadOnlyBlockDevice::open(path.to_string_lossy().as_ref(), &opts).expect("abrir");
        let scan = scan_raw_mft_orphans(&mut device, &[], &[]).expect("escanear");
        assert!(scan
            .warnings
            .iter()
            .any(|w| w.contains("limitado a los primeros 16 MiB")));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
