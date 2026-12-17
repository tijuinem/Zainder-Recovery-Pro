//! Puerto de server/engine/parsers/partitionParser.ts — MBR/EBR/GPT/SUPERFLOPPY.
//! Lectura exclusivamente a través de ReadOnlyBlockDevice (solo-lectura).

use serde::{Deserialize, Serialize};

use crate::contract::{FilesystemType, PartitionInfo, PartitionScheme, VolumeGeometry};
use crate::error::{EngineError, EngineResult};
use crate::read_only::ReadOnlyBlockDevice;

const MAX_EBR_CHAIN: usize = 64;
const MAX_GPT_ENTRIES: u32 = 256;

/// Resultado de parsePartitions (ver TS).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PartitionParseResult {
    pub partitions: Vec<PartitionInfo>,
    pub warnings: Vec<String>,
}

/// Valor de retorno de probeFilesystemSignature (ver TS).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct FilesystemSignatureProbe {
    pub filesystem_type: FilesystemType,
    pub volume_label: String,
    pub is_encrypted: bool,
    pub warnings: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub volume_geometry: Option<VolumeGeometry>,
}

fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 => "FAT16 (<32MB)",
        0x05 => "Extendida CHS",
        0x06 => "FAT16B",
        0x07 => "NTFS / exFAT / HPFS",
        0x0b => "FAT32 CHS",
        0x0c => "FAT32 LBA",
        0x0e => "FAT16 LBA",
        0x0f => "Extendida LBA",
        0x82 => "Linux Swap",
        0x83 => "Linux Native",
        0xee => "GPT Protective MBR",
        0xef => "EFI System Partition",
        _ => "Tipo MBR desconocido",
    }
}

fn gpt_guid_name(guid: &str) -> &'static str {
    match guid {
        "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7" => "Microsoft Basic Data (NTFS/FAT32/exFAT)",
        "C12A7328-F81F-11D2-BA4B-00A0C93EC93B" => "EFI System Partition (ESP)",
        "E3C9E316-0B5C-4DB8-817D-F92DF00215AE" => "Microsoft Reserved (MSR)",
        "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC" => "Windows Recovery Environment",
        "0FC63DAF-8483-4772-8E79-3D69D8477DE4" => "Linux Filesystem Data",
        _ => "Partición GPT",
    }
}

/// CRC32 (poly 0xEDB88320, init/final XOR 0xFFFFFFFF) — implementación manual.
pub fn crc32(buf: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in buf {
        crc ^= b as u32;
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xedb88320 & mask);
        }
    }
    crc ^ 0xffff_ffff
}

fn format_guid(buf: &[u8]) -> String {
    if buf.len() < 16 {
        return "00000000-0000-0000-0000-000000000000".to_string();
    }
    let d1 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
    let d2 = u16::from_le_bytes([buf[4], buf[5]]);
    let d3 = u16::from_le_bytes([buf[6], buf[7]]);
    let d4: String = buf[8..10].iter().map(|b| format!("{b:02X}")).collect();
    let d5: String = buf[10..16].iter().map(|b| format!("{b:02X}")).collect();
    format!("{d1:08X}-{d2:04X}-{d3:04X}-{d4}-{d5}")
}

/// `Buffer.toString('ascii')`: igual que latin1 pero enmascarando el bit alto.
fn ascii_slice(buf: &[u8]) -> String {
    buf.iter().map(|&b| (b & 0x7f) as char).collect()
}

fn decode_utf16le_trimmed(buf: &[u8]) -> String {
    let units: Vec<u16> = buf
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let text = String::from_utf16_lossy(&units);
    let cut = text.find('\u{0}').unwrap_or(text.len());
    text[..cut].trim().to_string()
}

/// Equivalente exacto de probeFilesystemSignature (TS).
///
/// Igual que el TS, siempre devuelve una sonda (con `FilesystemType::Raw` y
/// `"Sin firma reconocida"` cuando no reconoce el sector de arranque). No hay
/// caso `None`, por lo que no se expone un `Option` que obligue a `expect`s.
pub fn probe_filesystem_signature(
    device: &mut ReadOnlyBlockDevice,
    start_lba: u64,
) -> EngineResult<FilesystemSignatureProbe> {
    let warnings: Vec<String> = Vec::new();

    let vbr = match device.read_sectors_labeled(start_lba, 1, "PROBE_VBR", 1) {
        Ok(v) => v,
        Err(e) => {
            return Err(EngineError::new(e.code, e.message, e.recoverable)
                .with_details(e.details.unwrap_or_default()))
        }
    };
    if vbr.len() < 512 {
        return Ok(FilesystemSignatureProbe {
            filesystem_type: FilesystemType::Raw,
            volume_label: String::new(),
            is_encrypted: false,
            warnings: vec![
                "No se pudo leer el sector de arranque del volumen (<512 bytes).".to_string(),
            ],
            volume_geometry: None,
        });
    }

    let oem = &vbr[3..11];
    if oem == b"-FVE-FS-" {
        return Ok(FilesystemSignatureProbe {
            filesystem_type: FilesystemType::Bitlocker,
            volume_label: "Volumen BitLocker Cifrado".to_string(),
            is_encrypted: true,
            warnings: vec!["Cifrado BitLocker detectado (-FVE-FS-). Sin clave de recuperación no es posible listar metadatos internos.".to_string()],
            volume_geometry: None,
        });
    }

    if oem == b"NTFS    " {
        let bps = u16::from_le_bytes([vbr[11], vbr[12]]) as u64;
        let spc = vbr[13] as u64;
        let mft_lcn = u64::from_le_bytes([
            vbr[48], vbr[49], vbr[50], vbr[51], vbr[52], vbr[53], vbr[54], vbr[55],
        ]);
        let valid_geom =
            matches!(bps, 512 | 1024 | 2048 | 4096) && spc > 0 && (spc & (spc - 1)) == 0;
        // TS: Number.isSafeInteger(startLba + mftLcn * spc) && ... < totalSectors
        let metadata_start_lba = mft_lcn
            .checked_mul(spc)
            .and_then(|off| start_lba.checked_add(off))
            .filter(|&lba| lba >= start_lba && lba < device.total_sectors);
        let volume_geometry = valid_geom.then(|| VolumeGeometry {
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            bytes_per_cluster: bps * spc,
            metadata_start_lba,
            metadata_label: metadata_start_lba.map(|_| "$MFT".to_string()),
        });
        return Ok(FilesystemSignatureProbe {
            filesystem_type: FilesystemType::Ntfs,
            volume_label: "Volumen NTFS".to_string(),
            is_encrypted: false,
            warnings,
            volume_geometry,
        });
    }

    if oem == b"EXFAT   " {
        let bps_shift = vbr[108];
        let spc_shift = vbr[109];
        let fat_offset_sectors = u32::from_le_bytes([vbr[80], vbr[81], vbr[82], vbr[83]]) as u64;
        let valid_geom = (9..=12).contains(&bps_shift) && spc_shift <= 25;
        let bps: u64 = if valid_geom { 1u64 << bps_shift } else { 512 };
        let spc: u64 = if valid_geom { 1u64 << spc_shift } else { 1 };
        let metadata_start_lba = if valid_geom
            && start_lba
                .checked_add(fat_offset_sectors)
                .map(|lba| lba >= start_lba && lba < device.total_sectors)
                .unwrap_or(false)
        {
            Some(start_lba + fat_offset_sectors)
        } else {
            None
        };
        let volume_geometry = valid_geom.then(|| VolumeGeometry {
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            bytes_per_cluster: bps * spc,
            metadata_start_lba,
            metadata_label: metadata_start_lba.map(|_| "FAT exFAT".to_string()),
        });
        return Ok(FilesystemSignatureProbe {
            filesystem_type: FilesystemType::Exfat,
            volume_label: "Volumen exFAT".to_string(),
            is_encrypted: false,
            warnings,
            volume_geometry,
        });
    }

    let fat32_sig = &vbr[82..90];
    if fat32_sig == b"FAT32   " {
        let label = ascii_slice(&vbr[71..82]).trim().to_string();
        let bps = u16::from_le_bytes([vbr[11], vbr[12]]) as u64;
        let spc = vbr[13] as u64;
        let reserved = u16::from_le_bytes([vbr[14], vbr[15]]) as u64;
        let valid_geom = matches!(bps, 512 | 1024 | 2048 | 4096) && spc > 0;
        let metadata_start_lba = if valid_geom
            && start_lba
                .checked_add(reserved)
                .map(|lba| lba >= start_lba && lba < device.total_sectors)
                .unwrap_or(false)
        {
            Some(start_lba + reserved)
        } else {
            None
        };
        let volume_label = if !label.is_empty() && label != "NO NAME" {
            label
        } else {
            "Volumen FAT32".to_string()
        };
        let volume_geometry = valid_geom.then(|| VolumeGeometry {
            bytes_per_sector: bps,
            sectors_per_cluster: spc,
            bytes_per_cluster: bps * spc,
            metadata_start_lba,
            metadata_label: metadata_start_lba.map(|_| "FAT1".to_string()),
        });
        return Ok(FilesystemSignatureProbe {
            filesystem_type: FilesystemType::Fat32,
            volume_label,
            is_encrypted: false,
            warnings,
            volume_geometry,
        });
    }

    Ok(FilesystemSignatureProbe {
        filesystem_type: FilesystemType::Raw,
        volume_label: "Sin firma reconocida".to_string(),
        is_encrypted: false,
        warnings: vec!["Sector de arranque sin firma NTFS/FAT32/exFAT/-FVE-FS-.".to_string()],
        volume_geometry: None,
    })
}

struct MbrEntry {
    bootable: bool,
    part_type: u8,
    start_lba: u64,
    sector_count: u64,
}

/// Equivalente exacto de parsePartitions (TS).
pub fn parse_partitions(device: &mut ReadOnlyBlockDevice) -> EngineResult<PartitionParseResult> {
    let mut warnings: Vec<String> = Vec::new();
    let mut partitions: Vec<PartitionInfo> = Vec::new();

    let mbr = device.read_sectors_labeled(0, 1, "READ_MBR_LBA0", 1)?;
    if mbr.len() < 512 {
        warnings.push(
            "No se pudo leer el sector 0 (MBR). Dispositivo demasiado pequeño o ilegible."
                .to_string(),
        );
        return Ok(PartitionParseResult {
            partitions,
            warnings,
        });
    }

    let sig = u16::from_le_bytes([mbr[510], mbr[511]]);
    let oem = &mbr[3..11];
    let fat32_sig = &mbr[82..90];
    let has_direct_vbr_oem =
        oem == b"NTFS    " || oem == b"EXFAT   " || oem == b"-FVE-FS-" || fat32_sig == b"FAT32   ";

    if sig != 0xAA55 || has_direct_vbr_oem {
        // Check if superfloppy (direct VBR at LBA 0, with or without 0xAA55 boot signature)
        let direct_probe = probe_filesystem_signature(device, 0)?;
        if direct_probe.filesystem_type != FilesystemType::Raw {
            partitions.push(PartitionInfo {
                id: None,
                partition_index: 0,
                scheme: PartitionScheme::SUPERFLOPPY,
                start_lba: 0,
                sector_count: device.total_sectors,
                size_bytes: device.size_bytes,
                type_code: "DIRECT_VBR".to_string(),
                type_description: "Volumen sin tabla de particiones (Superfloppy)".to_string(),
                filesystem_type: direct_probe.filesystem_type,
                volume_label: direct_probe.volume_label,
                is_bootable: false,
                is_encrypted: direct_probe.is_encrypted,
                parse_warnings: direct_probe.warnings,
                volume_geometry: direct_probe.volume_geometry,
            });
            return Ok(PartitionParseResult {
                partitions,
                warnings,
            });
        }
        if sig != 0xAA55 {
            warnings.push(format!(
                "Firma MBR inválida en LBA 0 (esperado 0x55AA, encontrado 0x{:X}).",
                sig
            ));
            return Ok(PartitionParseResult {
                partitions,
                warnings,
            });
        }
    }

    // Inspect 4 primary MBR entries
    let mut has_protective_gpt = false;
    let mut mbr_entries: Vec<MbrEntry> = Vec::new();

    for i in 0..4 {
        let off = 446 + i * 16;
        let boot_flag = mbr[off];
        let part_type = mbr[off + 4];
        let start_lba =
            u32::from_le_bytes([mbr[off + 8], mbr[off + 9], mbr[off + 10], mbr[off + 11]]) as u64;
        let sector_count =
            u32::from_le_bytes([mbr[off + 12], mbr[off + 13], mbr[off + 14], mbr[off + 15]]) as u64;
        if part_type == 0 || sector_count == 0 {
            continue;
        }
        if part_type == 0xEE {
            has_protective_gpt = true;
        }
        mbr_entries.push(MbrEntry {
            bootable: boot_flag == 0x80,
            part_type,
            start_lba,
            sector_count,
        });
    }

    // Try GPT if protective MBR present or LBA 1 starts with 'EFI PART'
    let gpt_header = device.read_sectors_labeled(1, 1, "READ_GPT_HEADER_LBA1", 1)?;
    let gpt_header_is_signature = gpt_header.len() >= 92 && &gpt_header[0..8] == b"EFI PART";
    if has_protective_gpt || gpt_header_is_signature {
        let gpt_result = parse_gpt(device, &gpt_header)?;
        if !gpt_result.partitions.is_empty() {
            let mut all_warnings = warnings;
            all_warnings.extend(gpt_result.warnings);
            return Ok(PartitionParseResult {
                partitions: gpt_result.partitions,
                warnings: all_warnings,
            });
        }
        warnings.extend(gpt_result.warnings);
    }

    // Otherwise parse MBR + EBR chain safely
    let mut idx: i64 = 0;
    for entry in mbr_entries {
        if entry.part_type == 0x05 || entry.part_type == 0x0F {
            let ebr_parts = parse_ebr_chain(device, entry.start_lba, idx)?;
            idx += ebr_parts.partitions.len() as i64;
            partitions.extend(ebr_parts.partitions);
            warnings.extend(ebr_parts.warnings);
            continue;
        }

        let mut part_warnings: Vec<String> = Vec::new();
        if entry.start_lba + entry.sector_count > device.total_sectors {
            part_warnings.push(format!(
                "La partición excede la capacidad total ({} > {} sectores).",
                entry.start_lba + entry.sector_count,
                device.total_sectors
            ));
        }
        let probe = probe_filesystem_signature(device, entry.start_lba)?;
        partitions.push(PartitionInfo {
            id: None,
            partition_index: idx,
            scheme: PartitionScheme::MBR,
            start_lba: entry.start_lba,
            sector_count: entry.sector_count,
            size_bytes: entry.sector_count * device.sector_size,
            type_code: format!("0x{:02X}", entry.part_type),
            type_description: mbr_type_name(entry.part_type).to_string(),
            filesystem_type: probe.filesystem_type,
            volume_label: probe.volume_label,
            is_bootable: entry.bootable,
            is_encrypted: probe.is_encrypted,
            parse_warnings: part_warnings.into_iter().chain(probe.warnings).collect(),
            volume_geometry: probe.volume_geometry,
        });
        idx += 1;
    }

    Ok(PartitionParseResult {
        partitions,
        warnings,
    })
}

/// Equivalente exacto de parseEbrChain (TS).
fn parse_ebr_chain(
    device: &mut ReadOnlyBlockDevice,
    extended_base_lba: u64,
    starting_index: i64,
) -> EngineResult<PartitionParseResult> {
    let mut partitions: Vec<PartitionInfo> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut visited: std::collections::HashSet<u64> = std::collections::HashSet::new();

    let mut current_ebr_lba = extended_base_lba;
    let mut steps: usize = 0;

    while current_ebr_lba > 0 && steps < MAX_EBR_CHAIN {
        if visited.contains(&current_ebr_lba) {
            warnings.push(format!(
                "Ciclo infinito detectado en cadena EBR en LBA {current_ebr_lba}; recorrido detenido de forma segura."
            ));
            break;
        }
        visited.insert(current_ebr_lba);
        steps += 1;

        if current_ebr_lba >= device.total_sectors {
            warnings.push(format!(
                "Puntero EBR fuera de límites (LBA {current_ebr_lba})."
            ));
            break;
        }

        let ebr = device.read_sectors_labeled(current_ebr_lba, 1, "READ_EBR", 1)?;
        if ebr.len() < 512 || u16::from_le_bytes([ebr[510], ebr[511]]) != 0xAA55 {
            warnings.push(format!(
                "EBR corrupto o sin firma 0x55AA en LBA {current_ebr_lba}."
            ));
            break;
        }

        let part_type = ebr[446 + 4];
        let rel_start =
            u32::from_le_bytes([ebr[446 + 8], ebr[446 + 9], ebr[446 + 10], ebr[446 + 11]]) as u64;
        let sec_count =
            u32::from_le_bytes([ebr[446 + 12], ebr[446 + 13], ebr[446 + 14], ebr[446 + 15]]) as u64;

        if part_type != 0 && sec_count > 0 {
            let abs_start = current_ebr_lba + rel_start;
            let probe = probe_filesystem_signature(device, abs_start)?;
            partitions.push(PartitionInfo {
                id: None,
                partition_index: starting_index + partitions.len() as i64,
                scheme: PartitionScheme::MBR,
                start_lba: abs_start,
                sector_count: sec_count,
                size_bytes: sec_count * device.sector_size,
                type_code: format!("0x{:02X}", part_type),
                type_description: format!("{} (EBR)", mbr_type_name(part_type)),
                filesystem_type: probe.filesystem_type,
                volume_label: probe.volume_label,
                is_bootable: false,
                is_encrypted: probe.is_encrypted,
                parse_warnings: probe.warnings,
                volume_geometry: probe.volume_geometry,
            });
        }

        let next_type = ebr[462 + 4];
        let next_rel =
            u32::from_le_bytes([ebr[462 + 8], ebr[462 + 9], ebr[462 + 10], ebr[462 + 11]]) as u64;
        if (next_type == 0x05 || next_type == 0x0F) && next_rel > 0 {
            current_ebr_lba = extended_base_lba + next_rel;
        } else {
            break;
        }
    }

    Ok(PartitionParseResult {
        partitions,
        warnings,
    })
}

/// Equivalente exacto de parseGpt (TS).
fn parse_gpt(
    device: &mut ReadOnlyBlockDevice,
    header: &[u8],
) -> EngineResult<PartitionParseResult> {
    let mut partitions: Vec<PartitionInfo> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();

    if header.len() < 92 || &header[0..8] != b"EFI PART" {
        warnings.push("Cabecera GPT inválida en LBA 1.".to_string());
        return Ok(PartitionParseResult {
            partitions,
            warnings,
        });
    }

    let header_size = u32::from_le_bytes([header[12], header[13], header[14], header[15]]) as usize;
    if !(92..=512).contains(&header_size) {
        warnings.push(format!(
            "Tamaño de cabecera GPT anómalo ({header_size} bytes)."
        ));
        return Ok(PartitionParseResult {
            partitions,
            warnings,
        });
    }

    let expected_header_crc = u32::from_le_bytes([header[16], header[17], header[18], header[19]]);
    let mut header_copy = header[0..header_size].to_vec();
    header_copy[16..20].copy_from_slice(&[0, 0, 0, 0]);
    let actual_header_crc = crc32(&header_copy);
    if actual_header_crc != expected_header_crc {
        warnings.push(format!(
            "CRC32 de cabecera GPT no coincide (esperado 0x{expected_header_crc:x}, calculado 0x{actual_header_crc:x})."
        ));
    }

    let part_entry_lba = u64::from_le_bytes([
        header[72], header[73], header[74], header[75], header[76], header[77], header[78],
        header[79],
    ]);
    let num_part_entries =
        u32::from_le_bytes([header[80], header[81], header[82], header[83]]).min(MAX_GPT_ENTRIES);
    let size_of_part_entry = u32::from_le_bytes([header[84], header[85], header[86], header[87]]);

    if !(128..=512).contains(&size_of_part_entry) || part_entry_lba >= device.total_sectors {
        warnings.push(
            "Tabla de entradas GPT fuera de límites o tamaño de entrada inválido.".to_string(),
        );
        return Ok(PartitionParseResult {
            partitions,
            warnings,
        });
    }

    let total_table_bytes = num_part_entries as usize * size_of_part_entry as usize;
    let sectors_to_read = ((total_table_bytes as u64).div_ceil(device.sector_size)) as u32;
    let entry_table =
        device.read_sectors_labeled(part_entry_lba, sectors_to_read, "READ_GPT_ENTRIES", 1)?;

    let expected_entries_crc = u32::from_le_bytes([header[88], header[89], header[90], header[91]]);
    if entry_table.len() >= total_table_bytes {
        let actual_entries_crc = crc32(&entry_table[0..total_table_bytes]);
        if actual_entries_crc != expected_entries_crc {
            warnings.push(
                "CRC32 de tabla de entradas GPT no coincide; los registros pueden estar parcialmente dañados."
                    .to_string(),
            );
        }
    }

    let mut idx: i64 = 0;
    for i in 0..num_part_entries as usize {
        let off = i * size_of_part_entry as usize;
        if off + 128 > entry_table.len() {
            break;
        }

        let type_guid_buf = &entry_table[off..off + 16];
        if type_guid_buf.iter().all(|&b| b == 0) {
            continue;
        }

        let type_guid = format_guid(type_guid_buf);
        let first_lba = u64::from_le_bytes([
            entry_table[off + 32],
            entry_table[off + 33],
            entry_table[off + 34],
            entry_table[off + 35],
            entry_table[off + 36],
            entry_table[off + 37],
            entry_table[off + 38],
            entry_table[off + 39],
        ]);
        let last_lba = u64::from_le_bytes([
            entry_table[off + 40],
            entry_table[off + 41],
            entry_table[off + 42],
            entry_table[off + 43],
            entry_table[off + 44],
            entry_table[off + 45],
            entry_table[off + 46],
            entry_table[off + 47],
        ]);
        let part_name = decode_utf16le_trimmed(&entry_table[off + 56..off + 128]);

        if last_lba < first_lba || first_lba >= device.total_sectors {
            warnings.push(format!(
                "Entrada GPT #{i} con rango LBA inválido ({first_lba}..{last_lba}), omitida."
            ));
            continue;
        }

        let sector_count = last_lba
            .saturating_sub(first_lba)
            .saturating_add(1)
            .min(device.total_sectors - first_lba);
        let probe = probe_filesystem_signature(device, first_lba)?;
        let mut part_warnings = probe.warnings.clone();
        if last_lba >= device.total_sectors {
            part_warnings.push(format!(
                "lastLba ({last_lba}) supera el total de sectores de la imagen ({}).",
                device.total_sectors - 1
            ));
        }

        partitions.push(PartitionInfo {
            id: None,
            partition_index: idx,
            scheme: PartitionScheme::GPT,
            start_lba: first_lba,
            sector_count,
            size_bytes: sector_count * device.sector_size,
            type_code: type_guid.clone(),
            type_description: gpt_guid_name(&type_guid).to_string(),
            filesystem_type: probe.filesystem_type,
            volume_label: if !part_name.is_empty() {
                part_name
            } else {
                probe.volume_label
            },
            is_bootable: false,
            is_encrypted: probe.is_encrypted,
            parse_warnings: part_warnings,
            volume_geometry: probe.volume_geometry,
        });
        idx += 1;
    }

    Ok(PartitionParseResult {
        partitions,
        warnings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ascii_slice_masks_high_bit_like_node() {
        // Buffer.toString('ascii') enmascara con 0x7F.
        assert_eq!(ascii_slice(&[0x41, 0xc1, 0xff]), "AA\u{7f}");
    }

    #[test]
    fn format_guid_matches_js_layout() {
        let buf = [
            0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26,
            0x99, 0xc7,
        ];
        assert_eq!(format_guid(&buf), "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7");
    }

    #[test]
    fn crc32_matches_zlib_check_value() {
        assert_eq!(crc32(b"123456789"), 0xCBF4_3926);
    }
}
