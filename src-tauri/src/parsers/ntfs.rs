//! Parser NTFS: $Boot, $MFT con fixups USA, data runs, LFN, residentes.
//! Port 1:1 de server/engine/parsers/ntfsParser.ts

use crate::contract::{
    DataRunExtent, FilesystemType, PartitionInfo, RecoveredFileEntry, RecoveryConfidence,
};
use crate::error::EngineResult;
use crate::read_only::ReadOnlyBlockDevice;
use crate::util::{base64_decode, base64_encode};

/// Tope de registros `$MFT` que se escanean por partición. 64 K registros
/// (~64 MiB de MFT con registros de 1 KiB) cubre volúmenes pequeños y medianos
/// completos; en volúmenes mayores se emite un aviso de truncamiento en lugar
/// de cortar en silencio.
const MAX_MFT_RECORDS_SCAN: usize = 65_536;
const MAX_ATTR_ITERATIONS: usize = 64;
const MAX_DATA_RUNS: usize = 2048;
const FILETIME_EPOCH_DIFF_MS: i128 = 11_644_473_600_000;

/// LE u16 at offset
fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}
/// LE u32 at offset
fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}
/// LE i8 at offset
fn read_i8(buf: &[u8], off: usize) -> i8 {
    buf[off] as i8
}
/// LE u64 at offset
fn read_u64_le(buf: &[u8], off: usize) -> u64 {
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
/// FILETIME (2 x u32) -> ISO 8601 string or None.
/// Equivalente a `new Date(Number(msSinceUnix)).toISOString()` del TS:
/// siempre con milisegundos y sufijo `Z`, y correcto también para fechas
/// anteriores a 1970.
fn filetime_to_iso(ft_low: u32, ft_high: u32) -> Option<String> {
    let ticks = ((ft_high as i128) << 32) | (ft_low as i128);
    if ticks == 0 {
        return None;
    }
    let ms_since_unix = ticks / 10_000 - FILETIME_EPOCH_DIFF_MS;
    if !(-8_640_000_000_000_000..=8_640_000_000_000_000).contains(&ms_since_unix) {
        return None;
    }
    let secs = i64::try_from(ms_since_unix.div_euclid(1000)).ok()?;
    let nanos = u32::try_from(ms_since_unix.rem_euclid(1000) * 1_000_000).ok()?;
    let datetime = chrono::DateTime::<chrono::Utc>::from_timestamp(secs, nanos)?;
    Some(datetime.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

/// USA fixup para registros MFT
fn apply_usa_fixup(record: &mut [u8], bytes_per_sector: u64) -> (bool, Vec<String>) {
    let mut warnings = Vec::new();
    if record.len() < 48 {
        warnings.push("Registro MFT truncado (<48 bytes).".to_string());
        return (false, warnings);
    }
    let usa_offset = read_u16_le(record, 4) as usize;
    let usa_count = read_u16_le(record, 6) as usize;

    if usa_count < 2 || usa_offset < 42 || usa_offset + usa_count * 2 > record.len() {
        warnings.push("Update Sequence Array (USA) fuera de límites en registro MFT.".to_string());
        return (false, warnings);
    }

    let usn = read_u16_le(record, usa_offset);
    let sector_count = usa_count - 1;
    for s in 0..sector_count {
        let sector_end_offset = ((s + 1) * bytes_per_sector as usize) - 2;
        if sector_end_offset + 2 > record.len() {
            break;
        }
        let actual_end_word = read_u16_le(record, sector_end_offset);
        if actual_end_word != usn {
            warnings.push(format!(
                "Fallo de integridad USA en sector {} del registro MFT (esperado 0x{:x}, leído 0x{:x}).",
                s, usn, actual_end_word
            ));
            return (false, warnings);
        }
        let replacement_word = read_u16_le(record, usa_offset + 2 + s * 2);
        // Write back the fixup
        record[sector_end_offset] = (replacement_word & 0xFF) as u8;
        record[sector_end_offset + 1] = ((replacement_word >> 8) & 0xFF) as u8;
    }
    (true, warnings)
}

/// Decodifica data runs NTFS desde bytes de atributo
fn decode_data_runs(
    run_bytes: &[u8],
    partition_byte_start: u64,
    bytes_per_cluster: u64,
    volume_size_bytes: u64,
    is_compressed: bool,
) -> (Vec<DataRunExtent>, Vec<String>) {
    let mut runs = Vec::new();
    let mut warnings = Vec::new();
    let mut pos = 0usize;
    // i128: los deltas de 8 bytes (offSize=8) llegan a 2^63 y el `1 << 63`
    // desborda i64; el TS los maneja como Number (float).
    let mut prev_lcn: i128 = 0;
    let mut iterations = 0usize;

    while pos < run_bytes.len() && iterations < MAX_DATA_RUNS {
        iterations += 1;
        let header = run_bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }

        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;

        if len_size == 0
            || len_size > 8
            || off_size > 8
            || pos + len_size + off_size > run_bytes.len()
        {
            warnings.push("Data run NTFS malformado o truncado.".to_string());
            break;
        }

        // Read cluster count (little-endian, len_size bytes)
        let mut cluster_count: u64 = 0;
        for i in 0..len_size {
            cluster_count |= (run_bytes[pos + i] as u64) << (8 * i);
            pos += 1;
        }

        // Read LCN delta (little-endian, off_size bytes, signed)
        let mut lcn_delta: i128 = 0;
        if off_size > 0 {
            for i in 0..off_size {
                lcn_delta |= (run_bytes[pos + i] as i128) << (8 * i);
            }
            pos += off_size;

            // Extensión de signo sin desbordar (off_size puede ser 8).
            let sign_bit = 1i128 << (8 * off_size - 1);
            if lcn_delta >= sign_bit {
                lcn_delta -= 1i128 << (8 * off_size);
            }
        }

        if off_size == 0 {
            // Sparse run: no hay clústeres físicos; el contenido lógico son
            // ceros. Se conserva como extensión para no desplazar los runs
            // posteriores del archivo.
            if cluster_count > 0 {
                runs.push(DataRunExtent {
                    lcn: 0,
                    cluster_count,
                    byte_offset: 0,
                    byte_length: cluster_count.saturating_mul(bytes_per_cluster),
                    is_sparse: true,
                    is_compressed,
                });
            }
            continue;
        }

        let current_lcn = prev_lcn + lcn_delta;
        prev_lcn = current_lcn;

        if current_lcn < 0 || cluster_count == 0 {
            warnings.push(format!(
                "Data run NTFS con LCN negativo o longitud cero (LCN={}).",
                current_lcn
            ));
            break;
        }

        let rel_byte_offset = u64::try_from(current_lcn)
            .unwrap_or(u64::MAX)
            .saturating_mul(bytes_per_cluster);
        let byte_length = cluster_count.saturating_mul(bytes_per_cluster);

        if rel_byte_offset.saturating_add(byte_length) > volume_size_bytes {
            warnings.push(format!(
                "Data run NTFS excede los límites del volumen (LCN={}).",
                current_lcn
            ));
            break;
        }

        runs.push(DataRunExtent {
            lcn: current_lcn as u64,
            cluster_count,
            byte_offset: partition_byte_start.saturating_add(rel_byte_offset),
            byte_length,
            is_sparse: false,
            is_compressed,
        });
    }

    if iterations >= MAX_DATA_RUNS && pos < run_bytes.len() {
        warnings.push(format!(
            "Data runs NTFS limitados a {} entradas; el archivo puede quedar incompleto.",
            MAX_DATA_RUNS
        ));
    }

    (runs, warnings)
}

/// Estructura intermedia para metadatos de registros MFT
#[derive(Debug, Clone)]
struct RawMftMeta {
    parent_record_number: u64,
    name: String,
    is_directory: bool,
    is_deleted: bool,
    size_bytes: u64,
    created_utc: Option<String>,
    modified_utc: Option<String>,
    is_resident: bool,
    data_runs: Vec<DataRunExtent>,
    resident_base64: Option<String>,
    warnings: Vec<String>,
}

/// Resuelve la ruta completa de un registro MFT siguiendo la cadena de padres
fn resolve_path(rec_no: u64, parsed_map: &std::collections::BTreeMap<u64, RawMftMeta>) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut visited = std::collections::HashSet::new();
    let mut curr: Option<u64> = Some(rec_no);
    let mut depth = 0usize;

    while let Some(c) = curr {
        if depth >= 32 {
            break;
        }
        if visited.contains(&c) {
            break;
        }
        visited.insert(c);
        let Some(node) = parsed_map.get(&c) else {
            break;
        };
        if c == 5 || node.name == "." {
            break;
        }
        parts.insert(0, node.name.clone());
        if node.parent_record_number == c {
            break;
        }
        curr = Some(node.parent_record_number);
        depth += 1;
    }
    format!("/{}", parts.join("/"))
}

/// Analiza una partición NTFS y extrae la lista de archivos
pub fn parse_ntfs_partition(
    device: &mut ReadOnlyBlockDevice,
    partition: &PartitionInfo,
    trim_likely: bool,
) -> EngineResult<NtfsParseResult> {
    let mut warnings: Vec<String> = Vec::new();
    let mut files: Vec<RecoveredFileEntry> = Vec::new();

    let part_offset_bytes = partition.start_lba * device.sector_size;
    let part_size_bytes = partition.size_bytes;
    let boot_sector = device.read_sectors_labeled(partition.start_lba, 1, "NTFS_READ_BOOT", 1)?;

    if boot_sector.len() < 512 {
        warnings.push("No se pudo leer el $Boot de la partición NTFS.".to_string());
        return Ok(NtfsParseResult { files, warnings });
    }

    // Buffer.toString('ascii'): enmascara el bit alto de cada byte.
    let oem: String = boot_sector[3..11]
        .iter()
        .map(|&b| (b & 0x7f) as char)
        .collect();
    if oem == "-FVE-FS-" {
        warnings.push(
            "Volumen protegido por BitLocker (-FVE-FS-). Los registros $MFT están cifrados."
                .to_string(),
        );
        return Ok(NtfsParseResult { files, warnings });
    }
    if oem != "NTFS    " {
        warnings.push(format!("Firma OEM inválida para NTFS: \"{}\".", oem));
        return Ok(NtfsParseResult { files, warnings });
    }

    let bytes_per_sector = read_u16_le(&boot_sector, 11) as u64;
    let sectors_per_cluster = boot_sector[13] as u64;
    let total_sectors = read_u64_le(&boot_sector, 40);
    let mft_lcn = read_u64_le(&boot_sector, 48);
    let raw_clusters_per_mft_record = read_i8(&boot_sector, 64);

    if ![512u64, 1024, 2048, 4096].contains(&bytes_per_sector)
        || sectors_per_cluster == 0
        || (sectors_per_cluster & (sectors_per_cluster - 1)) != 0
    {
        warnings.push(format!(
            "Geometría NTFS inválida (bytesPerSector={}, sectorsPerCluster={}).",
            bytes_per_sector, sectors_per_cluster
        ));
        return Ok(NtfsParseResult { files, warnings });
    }

    let bytes_per_cluster = bytes_per_sector * sectors_per_cluster;
    let mft_record_size: u64 = if raw_clusters_per_mft_record > 0 {
        raw_clusters_per_mft_record as u64 * bytes_per_cluster
    } else {
        // JS `1 << n` usa el contador módulo 32; replicarlo evita pánicos con
        // valores corruptos como -128.
        1u64 << (raw_clusters_per_mft_record.unsigned_abs() & 0x1f)
    };

    if !(512..=4096).contains(&mft_record_size) {
        warnings.push(format!(
            "Tamaño de registro MFT fuera de rango ({} bytes).",
            mft_record_size
        ));
        return Ok(NtfsParseResult { files, warnings });
    }

    // `mftLcn` viene del $Boot y no es de fiar: un valor corrupto puede
    // desbordar u64 en `lcn * bytes_per_cluster`. Se satura para que el chequeo
    // de límites siga siendo correcto sin entrar en pánico en builds debug.
    let mft_byte_in_partition = mft_lcn.saturating_mul(bytes_per_cluster);
    let mft_byte_offset = part_offset_bytes.saturating_add(mft_byte_in_partition);
    if mft_byte_offset >= device.size_bytes || mft_byte_in_partition >= part_size_bytes {
        warnings.push("Puntero $MFT fuera de límites de la partición.".to_string());
        return Ok(NtfsParseResult { files, warnings });
    }

    // Leer MFT Record #0 primero para determinar los data runs del propio $MFT
    let mut mft_runs: Vec<DataRunExtent> = vec![DataRunExtent {
        lcn: mft_lcn,
        cluster_count: (256 * mft_record_size).div_ceil(bytes_per_cluster),
        byte_offset: mft_byte_offset,
        byte_length: 256 * mft_record_size,
        is_sparse: false,
        is_compressed: false,
    }];

    let mut mft0_buf =
        device.read_bytes_labeled(mft_byte_offset, mft_record_size, "NTFS_READ_MFT0", 1)?;
    let mft0_len = mft0_buf.len();

    if mft0_len == mft_record_size as usize && mft0_buf.len() >= 4 && &mft0_buf[0..4] == b"FILE" {
        // Igual que el TS: el fallo de fixup del registro #0 no se añade a
        // `warnings`; simplemente se omiten sus data runs.
        let (fix_ok, _fix_warnings) = apply_usa_fixup(&mut mft0_buf, bytes_per_sector);
        if fix_ok {
            let mut off = read_u16_le(&mft0_buf, 20) as usize;
            let mut it = 0usize;
            while off + 8 <= mft0_buf.len() && it < MAX_ATTR_ITERATIONS {
                it += 1;
                let attr_type = read_u32_le(&mft0_buf, off);
                if attr_type == 0xffff_ffff {
                    break;
                }
                let attr_len = read_u32_le(&mft0_buf, off + 4) as usize;
                if attr_len < 16 || off + attr_len > mft0_buf.len() {
                    break;
                }
                if attr_type == 0x80 && mft0_buf[off + 8] == 1 {
                    // Non-resident $DATA attribute for $MFT itself
                    let run_off = read_u16_le(&mft0_buf, off + 32) as usize;
                    if off + run_off < off + attr_len {
                        let volume_size = std::cmp::max(
                            part_size_bytes,
                            total_sectors.saturating_mul(bytes_per_sector),
                        );
                        let (decoded_runs, decoded_warnings) = decode_data_runs(
                            &mft0_buf[off + run_off..off + attr_len],
                            part_offset_bytes,
                            bytes_per_cluster,
                            volume_size,
                            false,
                        );
                        warnings.extend(decoded_warnings);
                        if !decoded_runs.is_empty() {
                            mft_runs = decoded_runs;
                        }
                    }
                }
                off += attr_len;
            }
        }
    }

    // Escanear registros MFT a través de los runs
    // BTreeMap: el TS itera `Map` en orden de inserción (registros ascendentes).
    let mut parsed_map: std::collections::BTreeMap<u64, RawMftMeta> =
        std::collections::BTreeMap::new();
    let mut current_record_number: u64 = 0;

    let mut mft_scan_truncated = false;
    for run in &mft_runs {
        if current_record_number >= MAX_MFT_RECORDS_SCAN as u64 {
            mft_scan_truncated = true;
            break;
        }
        if run.is_sparse {
            // Un tramo sparse del `$MFT` son ceros: no hay registros que
            // parsear, pero hay que avanzar la numeración para que los runs
            // siguientes conserven sus números de registro.
            let records_in_run = run.byte_length / mft_record_size;
            let allowed = MAX_MFT_RECORDS_SCAN as u64 - current_record_number;
            current_record_number =
                current_record_number.saturating_add(records_in_run.min(allowed));
            continue;
        }
        // Un run del `$MFT` puede superar el tope de lectura del dispositivo
        // (16 MiB). Se recorre por bloques alineados al tamaño de registro en
        // lugar de leer solo el primero y saltarse el resto del run.
        let mut run_offset = run.byte_offset;
        let mut run_remaining = run.byte_length;
        while run_remaining > 0 && current_record_number < MAX_MFT_RECORDS_SCAN as u64 {
            let max_bytes_in_run = std::cmp::min(
                run_remaining,
                (MAX_MFT_RECORDS_SCAN as u64 - current_record_number) * mft_record_size,
            );
            let chunk =
                device.read_bytes_labeled(run_offset, max_bytes_in_run, "NTFS_SCAN_MFT", 1)?;
            if chunk.is_empty() {
                break;
            }
            let count = chunk.len() / mft_record_size as usize;
            if count == 0 {
                break;
            }

            for i in 0..count {
                let rec_no = current_record_number;
                current_record_number += 1;
                let rec_start = i * mft_record_size as usize;
                let rec_end = std::cmp::min(rec_start + mft_record_size as usize, chunk.len());
                let rec = &chunk[rec_start..rec_end];

                if rec.len() < 4 || &rec[0..4] != b"FILE" {
                    continue;
                }

                let mut rec_warnings: Vec<String> = Vec::new();
                let mut rec_bytes = rec.to_vec();
                let (_fix_ok, fix_warns) = apply_usa_fixup(&mut rec_bytes, bytes_per_sector);
                rec_warnings.extend(fix_warns);

                let flags = read_u16_le(&rec_bytes, 22);
                let is_in_use = (flags & 0x01) != 0;
                let is_directory = (flags & 0x02) != 0;

                let mut attr_offset = read_u16_le(&rec_bytes, 20) as usize;
                if attr_offset < 42 || attr_offset >= mft_record_size as usize {
                    continue;
                }

                let mut best_name = String::new();
                let mut best_namespace: i32 = -1;
                let mut parent_ref: u64 = 5; // Default to root directory record
                let mut created_utc: Option<String> = None;
                let mut modified_utc: Option<String> = None;
                let mut data_size: u64 = 0;
                let mut is_resident: bool = true;
                let mut data_runs: Vec<DataRunExtent> = Vec::new();
                let mut resident_base64: Option<String> = None;
                let mut has_data_attr = false;

                let mut iter = 0usize;
                while attr_offset + 8 <= mft_record_size as usize && iter < MAX_ATTR_ITERATIONS {
                    iter += 1;
                    let attr_type = read_u32_le(&rec_bytes, attr_offset);
                    if attr_type == 0xffff_ffff {
                        break;
                    }
                    let attr_len = read_u32_le(&rec_bytes, attr_offset + 4) as usize;
                    if attr_len < 16 || attr_offset + attr_len > mft_record_size as usize {
                        rec_warnings.push("Atributo MFT truncado o longitud inválida.".to_string());
                        break;
                    }

                    let non_resident_flag = rec_bytes[attr_offset + 8];
                    let name_len = rec_bytes[attr_offset + 9];

                    if attr_type == 0x10 && non_resident_flag == 0 {
                        // $STANDARD_INFORMATION
                        let content_off =
                            attr_offset + read_u16_le(&rec_bytes, attr_offset + 20) as usize;
                        if content_off + 32 <= attr_offset + attr_len {
                            created_utc = filetime_to_iso(
                                read_u32_le(&rec_bytes, content_off),
                                read_u32_le(&rec_bytes, content_off + 4),
                            );
                            modified_utc = filetime_to_iso(
                                read_u32_le(&rec_bytes, content_off + 8),
                                read_u32_le(&rec_bytes, content_off + 12),
                            );
                        }
                    } else if attr_type == 0x30 && non_resident_flag == 0 {
                        // $FILE_NAME
                        let content_off =
                            attr_offset + read_u16_le(&rec_bytes, attr_offset + 20) as usize;
                        if content_off + 66 <= attr_offset + attr_len {
                            let p_low = read_u32_le(&rec_bytes, content_off) as u64;
                            let p_high = read_u16_le(&rec_bytes, content_off + 4) as u64;
                            let candidate_parent = p_low | (p_high << 32);
                            let fname_len_chars = rec_bytes[content_off + 64] as usize;
                            let fname_namespace = rec_bytes[content_off + 65];
                            let fname_byte_len = fname_len_chars * 2;

                            if content_off + 66 + fname_byte_len <= attr_offset + attr_len {
                                let candidate_name_bytes =
                                    &rec_bytes[content_off + 66..content_off + 66 + fname_byte_len];
                                // Convert UTF-16LE to String
                                let candidate_name =
                                    if fname_byte_len > 0 && fname_byte_len % 2 == 0 {
                                        String::from_utf16_lossy(
                                            candidate_name_bytes
                                                .chunks_exact(2)
                                                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                                                .collect::<Vec<u16>>()
                                                .as_slice(),
                                        )
                                    } else {
                                        String::new()
                                    };

                                // Prefer Win32 (1) or Win32+DOS (3) over DOS-only (2)
                                let rank = if fname_namespace == 1 || fname_namespace == 3 {
                                    3
                                } else if fname_namespace == 0 {
                                    2
                                } else {
                                    1
                                };
                                if rank as i32 > best_namespace {
                                    best_namespace = rank as i32;
                                    best_name = candidate_name;
                                    parent_ref = candidate_parent;
                                }
                                if created_utc.is_none() {
                                    created_utc = filetime_to_iso(
                                        read_u32_le(&rec_bytes, content_off + 8),
                                        read_u32_le(&rec_bytes, content_off + 12),
                                    );
                                }
                                if modified_utc.is_none() {
                                    modified_utc = filetime_to_iso(
                                        read_u32_le(&rec_bytes, content_off + 16),
                                        read_u32_le(&rec_bytes, content_off + 20),
                                    );
                                }
                                if !has_data_attr && !is_directory {
                                    data_size = read_u64_le(&rec_bytes, content_off + 48);
                                }
                            }
                        }
                    } else if attr_type == 0x80 && name_len == 0 {
                        // Unnamed primary $DATA stream
                        has_data_attr = true;
                        let attr_flags = read_u16_le(&rec_bytes, attr_offset + 12);
                        if attr_flags & 0x0001 != 0 {
                            rec_warnings.push(
                                "Archivo NTFS comprimido (LZNT1): se descomprime al exportar. Si el flujo está dañado, las unidades ilegibles se rellenan con ceros."
                                    .to_string(),
                            );
                        }
                        if attr_flags & 0x4000 != 0 {
                            rec_warnings.push(
                                "Archivo NTFS cifrado con EFS: el contenido no se puede recuperar sin la clave."
                                    .to_string(),
                            );
                        }
                        if non_resident_flag == 0 {
                            // Resident
                            is_resident = true;
                            let content_len = read_u32_le(&rec_bytes, attr_offset + 16) as usize;
                            let content_off =
                                attr_offset + read_u16_le(&rec_bytes, attr_offset + 20) as usize;
                            if content_off + content_len <= attr_offset + attr_len {
                                data_size = content_len as u64;
                                resident_base64 = Some(base64_encode(
                                    &rec_bytes[content_off..content_off + content_len],
                                ));
                            }
                        } else {
                            // Non-resident
                            is_resident = false;
                            if attr_offset + 56 <= attr_offset + attr_len {
                                data_size = read_u64_le(&rec_bytes, attr_offset + 48);
                                let run_off = read_u16_le(&rec_bytes, attr_offset + 32) as usize;
                                if attr_offset + run_off < attr_offset + attr_len {
                                    let volume_size = std::cmp::max(
                                        part_size_bytes,
                                        total_sectors * bytes_per_sector,
                                    );
                                    let (decoded_runs, decoded_warnings) = decode_data_runs(
                                        &rec_bytes[attr_offset + run_off..attr_offset + attr_len],
                                        part_offset_bytes,
                                        bytes_per_cluster,
                                        volume_size,
                                        attr_flags & 0x0001 != 0,
                                    );
                                    rec_warnings.extend(decoded_warnings);
                                    data_runs = decoded_runs;
                                }
                            }
                        }
                    }

                    attr_offset += attr_len;
                }

                if iter >= MAX_ATTR_ITERATIONS {
                    rec_warnings.push(format!(
                        "Atributos del registro MFT limitados a {}; pueden faltar datos del archivo.",
                        MAX_ATTR_ITERATIONS
                    ));
                }

                if best_name.is_empty() {
                    continue;
                }

                // Igual que el TS: los metaficheros internos 0..11 en uso se
                // registran como directorios (para resolver rutas de sus hijos),
                // aunque después se excluyan de la lista exportada.
                if rec_no < 12 && best_name.starts_with('$') && is_in_use {
                    parsed_map.insert(
                        rec_no,
                        RawMftMeta {
                            parent_record_number: parent_ref,
                            name: best_name,
                            is_directory: true,
                            is_deleted: false,
                            size_bytes: 0,
                            created_utc,
                            modified_utc,
                            is_resident: true,
                            data_runs: Vec::new(),
                            resident_base64: None,
                            warnings: rec_warnings,
                        },
                    );
                    continue;
                }

                // Guardar metadatos del registro
                parsed_map.insert(
                    rec_no,
                    RawMftMeta {
                        parent_record_number: parent_ref,
                        name: best_name,
                        is_directory,
                        is_deleted: !is_in_use,
                        size_bytes: if is_directory { 0 } else { data_size },
                        created_utc,
                        modified_utc,
                        is_resident,
                        data_runs,
                        resident_base64,
                        warnings: rec_warnings,
                    },
                );
            }

            // Avanza exactamente los registros procesados para no desalinear
            // el siguiente bloque si la lectura no acabase en frontera de
            // registro.
            let consumed = (count as u64) * mft_record_size;
            run_offset = run_offset.saturating_add(consumed);
            run_remaining = run_remaining.saturating_sub(consumed);
        }
    }

    if mft_scan_truncated || current_record_number >= MAX_MFT_RECORDS_SCAN as u64 {
        warnings.push(format!(
            "Escaneo del $MFT limitado a {} registros; pueden faltar archivos en volúmenes con más entradas.",
            MAX_MFT_RECORDS_SCAN
        ));
    }

    // Construir la lista final de archivos
    for (rec_no, meta) in &parsed_map {
        // Excluir registros de metadatos NTFS ocultos 0..11
        if *rec_no < 12 {
            continue;
        }

        let (confidence, reason) = if meta.is_directory {
            if meta.is_deleted {
                (
                    RecoveryConfidence::MEDIA,
                    "Entrada de directorio borrada en $MFT.".to_string(),
                )
            } else {
                (RecoveryConfidence::ALTA, "Directorio activo.".to_string())
            }
        } else if meta.is_deleted {
            if meta.is_resident && meta.resident_base64.is_some() {
                (RecoveryConfidence::ALTA, "Archivo residente almacenado íntegramente dentro del registro $MFT (inmune a fragmentación externa).".to_string())
            } else if !meta.data_runs.is_empty() {
                if trim_likely {
                    (RecoveryConfidence::BAJA, "Archivo borrado no residente en SSD/NVMe: TRIM puede haber borrado los bloques físicos.".to_string())
                } else {
                    (RecoveryConfidence::MEDIA, "Registro $MFT borrado con data runs válidos; recuperable si los clústeres no fueron sobrescritos.".to_string())
                }
            } else {
                (
                    RecoveryConfidence::NULA,
                    "Sin data runs ni contenido residente en el registro $MFT.".to_string(),
                )
            }
        } else {
            (
                RecoveryConfidence::ALTA,
                "Archivo activo con metadatos y asignación íntegros.".to_string(),
            )
        };

        files.push(RecoveredFileEntry {
            id: None,
            partition_index: partition.partition_index,
            filesystem_type: FilesystemType::Ntfs,
            record_id: format!("MFT#{}", rec_no),
            parent_record_id: format!("MFT#{}", meta.parent_record_number),
            name: meta.name.clone(),
            full_path: resolve_path(*rec_no, &parsed_map),
            is_directory: meta.is_directory,
            is_deleted: meta.is_deleted,
            size_bytes: meta.size_bytes,
            created_utc: meta.created_utc.clone(),
            modified_utc: meta.modified_utc.clone(),
            recovery_confidence: confidence,
            confidence_reason: reason,
            is_resident: meta.is_resident,
            data_runs: meta.data_runs.clone(),
            resident_base64: meta.resident_base64.clone(),
            warnings: meta.warnings.clone(),
            category: None,
            detected_signature_mismatch: None,
        });
    }

    Ok(NtfsParseResult { files, warnings })
}

/// Extrae el contenido de un archivo NTFS usando datos residentes o data runs
/// Tope de lectura por chunk. Coincide con `MAX_READ_CHUNK` del dispositivo,
/// pero se repite aquí para consumir un `data run` completo de varios GiB en
/// lugar de truncarlo en la primera lectura.
const EXTRACT_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

/// Unidad de compresión NTFS: siempre 16 clústeres lógicos.
const NTFS_COMPRESSION_UNIT_CLUSTERS: u64 = 16;
/// Tamaño de un sub-bloque LZNT1 dentro de una unidad de compresión.
const LZNT1_SUBBLOCK_BYTES: usize = 4096;

/// Descomprime una unidad de compresión LZNT1 completa.
///
/// El flujo es una secuencia de sub-bloques de 4 KiB. Cada sub-bloque empieza
/// con una cabecera u16 little-endian: los 12 bits bajos codifican
/// `longitud_total - 3` y el bit 0x8000 indica si está comprimido. Un
/// sub-bloque sin comprimir almacena exactamente 4 KiB tras la cabecera. Uno
/// comprimido contiene un byte de *tag* por cada 8 tokens; el bit 0 es un
/// literal y el bit 1 una frase (desplazamiento + longitud) que puede solapar.
///
/// La descompresión es tolerante a daños: si el flujo se corrompe se detiene
/// y el resto de la unidad queda a cero, para que el usuario pueda recuperar
/// al menos la parte válida.
fn lznt1_decompress_unit(src: &[u8], dest_size: usize) -> Vec<u8> {
    let mut dest = vec![0u8; dest_size];
    let mut cpos = 0usize;
    let mut dpos = 0usize;

    while dpos + LZNT1_SUBBLOCK_BYTES <= dest_size {
        if cpos + 2 > src.len() {
            break;
        }
        let header = u16::from_le_bytes([src[cpos], src[cpos + 1]]);
        if header == 0 {
            break;
        }
        let total = (header & 0x0fff) as usize + 3;
        if cpos + total > src.len() {
            break;
        }
        let sb_end = cpos + total;
        let sb_dest_start = dpos;
        let sb_dest_end = dpos + LZNT1_SUBBLOCK_BYTES;

        if header & 0x8000 == 0 {
            // Sub-bloque sin comprimir: cabecera + 4 KiB exactos.
            if total != LZNT1_SUBBLOCK_BYTES + 2 {
                break;
            }
            dest[sb_dest_start..sb_dest_end]
                .copy_from_slice(&src[cpos + 2..cpos + 2 + LZNT1_SUBBLOCK_BYTES]);
            dpos = sb_dest_end;
            cpos = sb_end;
            continue;
        }

        let mut p = cpos + 2;
        'subblock: while p < sb_end {
            let tag = src[p];
            p += 1;
            for bit in 0..8u8 {
                if p >= sb_end || dpos >= sb_dest_end {
                    break 'subblock;
                }
                if (tag >> bit) & 1 == 0 {
                    // Token literal.
                    dest[dpos] = src[p];
                    dpos += 1;
                    p += 1;
                } else {
                    // Token de frase: nunca puede ser el primero del sub-bloque.
                    if dpos == sb_dest_start || p + 2 > sb_end {
                        break 'subblock;
                    }
                    let pt = u16::from_le_bytes([src[p], src[p + 1]]);
                    p += 2;
                    let mut lg = 0u32;
                    let mut probe = dpos - sb_dest_start - 1;
                    while probe >= 0x10 {
                        lg += 1;
                        probe >>= 1;
                    }
                    let back = ((pt >> (12 - lg)) as usize).saturating_add(1);
                    if back > dpos - sb_dest_start {
                        break 'subblock;
                    }
                    let len = ((pt & (0x0fff >> lg)) as usize).saturating_add(3);
                    if dpos + len > sb_dest_end {
                        break 'subblock;
                    }
                    let from = dpos - back;
                    // Copia byte a byte para respetar los solapamientos.
                    for k in 0..len {
                        dest[dpos] = dest[from + k];
                        dpos += 1;
                    }
                }
            }
        }
        // ntfs-3g rellena con ceros un sub-bloque incompleto.
        if dpos < sb_dest_end {
            dpos = sb_dest_end;
        }
        cpos = sb_end;
    }

    dest
}

/// Deduce los bytes por clúster a partir de los runs ya decodificados.
fn infer_bytes_per_cluster(entry: &RecoveredFileEntry) -> Option<u64> {
    for run in &entry.data_runs {
        if run.cluster_count > 0 && run.byte_length % run.cluster_count == 0 {
            let bpc = run.byte_length / run.cluster_count;
            if bpc > 0 {
                return Some(bpc);
            }
        }
    }
    None
}

fn emit_compression_unit(
    physical: &[u8],
    unit_size: usize,
    emit_len: usize,
    sink: &mut dyn FnMut(&[u8]) -> EngineResult<()>,
) -> EngineResult<()> {
    if physical.len() >= unit_size {
        // Unidad almacenada sin comprimir (16 clústeres completos).
        sink(&physical[..emit_len.min(unit_size)])?;
    } else if physical.is_empty() {
        // Unidad totalmente sparse: ceros.
        let zeros = [0u8; 64 * 1024];
        let mut left = emit_len;
        while left > 0 {
            let n = left.min(zeros.len());
            sink(&zeros[..n])?;
            left -= n;
        }
    } else {
        let out = lznt1_decompress_unit(physical, unit_size);
        sink(&out[..emit_len.min(out.len())])?;
    }
    Ok(())
}

/// Extrae un archivo NTFS comprimido agrupando los data runs en unidades de
/// compresión de 16 clústeres. Devuelve `None` si no se pueden deducir los
/// bytes por clúster, para que el llamador use el recorrido plano.
fn stream_ntfs_compressed(
    device: &mut ReadOnlyBlockDevice,
    entry: &RecoveredFileEntry,
    sink: &mut dyn FnMut(&[u8]) -> EngineResult<()>,
) -> EngineResult<Option<u64>> {
    let Some(bytes_per_cluster) = infer_bytes_per_cluster(entry) else {
        return Ok(None);
    };
    let unit_bytes = bytes_per_cluster.saturating_mul(NTFS_COMPRESSION_UNIT_CLUSTERS);
    if unit_bytes == 0 || unit_bytes > usize::MAX as u64 {
        return Ok(None);
    }
    let unit_size = unit_bytes as usize;

    let mut written: u64 = 0;
    let mut remaining = entry.size_bytes;
    let mut physical: Vec<u8> = Vec::with_capacity(unit_size);
    let mut unit_filled: u64 = 0;

    for run in &entry.data_runs {
        if remaining == 0 {
            break;
        }
        let mut run_left = run.byte_length;
        let mut phys_off = run.byte_offset;
        while run_left > 0 && remaining > 0 {
            let room = unit_bytes.saturating_sub(unit_filled);
            if room == 0 {
                break;
            }
            let take = run_left.min(room);
            if !run.is_sparse {
                let mut left = take;
                let mut off = phys_off;
                while left > 0 {
                    let want = left.min(EXTRACT_CHUNK_BYTES);
                    let buf = device.read_bytes_labeled(off, want, "EXTRACT_NTFS_COMPRESSED", 1)?;
                    let n = buf.len() as u64;
                    if n == 0 {
                        break;
                    }
                    physical.extend_from_slice(&buf);
                    off = off.saturating_add(n);
                    left -= n;
                }
                phys_off = off;
            }
            run_left -= take;
            unit_filled += take;

            if unit_filled == unit_bytes {
                let emit_len = remaining.min(unit_bytes) as usize;
                emit_compression_unit(&physical, unit_size, emit_len, sink)?;
                written = written.saturating_add(emit_len as u64);
                remaining = remaining.saturating_sub(emit_len as u64);
                physical.clear();
                unit_filled = 0;
            }
        }
    }

    if remaining > 0 && unit_filled > 0 {
        let emit_len = remaining.min(unit_filled) as usize;
        emit_compression_unit(&physical, unit_size, emit_len, sink)?;
        written = written.saturating_add(emit_len as u64);
    }

    Ok(Some(written))
}

#[cfg(test)]
pub fn extract_ntfs_file_content(
    device: &mut ReadOnlyBlockDevice,
    entry: &RecoveredFileEntry,
) -> EngineResult<Vec<u8>> {
    let mut chunks: Vec<u8> = Vec::new();
    stream_ntfs_file_content(device, entry, &mut |chunk| {
        chunks.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(chunks)
}

/// Extrae el contenido entregándolo por chunks al `sink`, sin acumular el
/// archivo completo en memoria. Recorre cada `data run` hasta agotarlo,
/// pidiendo como máximo `EXTRACT_CHUNK_BYTES` por lectura.
pub fn stream_ntfs_file_content(
    device: &mut ReadOnlyBlockDevice,
    entry: &RecoveredFileEntry,
    sink: &mut dyn FnMut(&[u8]) -> EngineResult<()>,
) -> EngineResult<u64> {
    if entry.is_resident && entry.resident_base64.as_ref().is_some() {
        let decoded = base64_decode(entry.resident_base64.as_ref().unwrap());
        let take = decoded
            .len()
            .min(usize::try_from(entry.size_bytes).unwrap_or(usize::MAX));
        sink(&decoded[..take])?;
        return Ok(take as u64);
    }
    if entry.data_runs.is_empty() || entry.size_bytes == 0 {
        return Ok(0);
    }

    if entry.data_runs.iter().any(|run| run.is_compressed) {
        if let Some(written) = stream_ntfs_compressed(device, entry, sink)? {
            return Ok(written);
        }
    }

    let mut written: u64 = 0;
    let mut remaining = entry.size_bytes;
    for run in &entry.data_runs {
        if remaining == 0 {
            break;
        }
        if run.is_sparse {
            // Hueco lógico (sparse): se reconstruye con ceros para conservar
            // el desplazamiento del resto del archivo.
            let mut hole = remaining.min(run.byte_length);
            let zeros = [0u8; 64 * 1024];
            while hole > 0 {
                let n = hole.min(zeros.len() as u64) as usize;
                sink(&zeros[..n])?;
                written = written.saturating_add(n as u64);
                remaining = remaining.saturating_sub(n as u64);
                hole -= n as u64;
            }
            continue;
        }
        let mut run_remaining = remaining.min(run.byte_length);
        let mut offset = run.byte_offset;
        while run_remaining > 0 {
            let want = run_remaining.min(EXTRACT_CHUNK_BYTES);
            let buf = device.read_bytes_labeled(offset, want, "EXTRACT_NTFS_RUN", 1)?;
            let n = buf.len() as u64;
            if n == 0 {
                break;
            }
            sink(&buf)?;
            written = written.saturating_add(n);
            remaining = remaining.saturating_sub(n);
            run_remaining = run_remaining.saturating_sub(n);
            offset = offset.saturating_add(n);
        }
    }
    Ok(written)
}

// ---------------------------------------------------------------------------
// Mapa de asignación ($Bitmap) para carving sobre espacio no asignado
// ---------------------------------------------------------------------------

/// Extensión lógica del archivo `$Bitmap`. Los bytes lógicos son consecutivos;
/// `physical_offset = None` representa un *sparse run* (clústeres libres).
struct BitmapExtent {
    logical_offset: u64,
    physical_offset: Option<u64>,
    length: u64,
}

/// Decodifica los data runs del `$Bitmap` conservando los sparse runs, que son
/// necesarios para mantener alineados los bits con los números de clúster.
fn decode_bitmap_extents(
    run_bytes: &[u8],
    partition_byte_start: u64,
    bytes_per_cluster: u64,
    volume_size_bytes: u64,
) -> (Vec<BitmapExtent>, Vec<String>) {
    let mut extents = Vec::new();
    let mut warnings = Vec::new();
    let mut pos = 0usize;
    let mut prev_lcn: i128 = 0;
    let mut logical: u64 = 0;
    let mut iterations = 0usize;

    while pos < run_bytes.len() && iterations < MAX_DATA_RUNS {
        iterations += 1;
        let header = run_bytes[pos];
        pos += 1;
        if header == 0 {
            break;
        }
        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0
            || len_size > 8
            || off_size > 8
            || pos + len_size + off_size > run_bytes.len()
        {
            warnings.push("Data run de $Bitmap malformado o truncado.".to_string());
            break;
        }

        let mut cluster_count: u64 = 0;
        for i in 0..len_size {
            cluster_count |= (run_bytes[pos + i] as u64) << (8 * i);
        }
        pos += len_size;

        let mut lcn_delta: i128 = 0;
        if off_size > 0 {
            for i in 0..off_size {
                lcn_delta |= (run_bytes[pos + i] as i128) << (8 * i);
            }
            pos += off_size;
            let sign_bit = 1i128 << (8 * off_size - 1);
            if lcn_delta >= sign_bit {
                lcn_delta -= 1i128 << (8 * off_size);
            }
        }

        if cluster_count == 0 {
            continue;
        }
        let length = cluster_count.saturating_mul(bytes_per_cluster);
        if off_size == 0 {
            // Sparse: todos los bits son cero (clústeres libres).
            extents.push(BitmapExtent {
                logical_offset: logical,
                physical_offset: None,
                length,
            });
            logical = logical.saturating_add(length);
            continue;
        }

        let current_lcn = prev_lcn + lcn_delta;
        prev_lcn = current_lcn;
        if current_lcn < 0 {
            warnings.push("Data run de $Bitmap con LCN negativo.".to_string());
            break;
        }
        let rel_byte_offset = u64::try_from(current_lcn)
            .unwrap_or(u64::MAX)
            .saturating_mul(bytes_per_cluster);
        if rel_byte_offset.saturating_add(length) > volume_size_bytes {
            warnings.push("Data run de $Bitmap excede los límites del volumen.".to_string());
            break;
        }
        extents.push(BitmapExtent {
            logical_offset: logical,
            physical_offset: Some(partition_byte_start.saturating_add(rel_byte_offset)),
            length,
        });
        logical = logical.saturating_add(length);
    }

    if iterations >= MAX_DATA_RUNS && pos < run_bytes.len() {
        warnings.push(format!(
            "Data runs del $Bitmap limitados a {} entradas; el mapa de asignación puede estar incompleto.",
            MAX_DATA_RUNS
        ));
    }

    (extents, warnings)
}

/// Lee el `$Bitmap` (registro MFT 6) de una partición NTFS y devuelve los
/// rangos de bytes **asignados** en coordenadas absolutas del dispositivo.
///
/// `Ok(None)` significa que no hay un mapa fiable y el llamador debe escanear
/// la partición completa para no perder datos recuperables.
pub fn ntfs_allocated_ranges(
    device: &mut ReadOnlyBlockDevice,
    partition: &PartitionInfo,
) -> EngineResult<Option<crate::parsers::AllocationMapResult>> {
    let mut warnings: Vec<String> = Vec::new();
    let boot = device.read_sectors_labeled(partition.start_lba, 1, "NTFS_ALLOC_BOOT", 1)?;
    if boot.len() < 512 || &boot[3..11] != b"NTFS    " {
        return Ok(None);
    }

    let bytes_per_sector = read_u16_le(&boot, 11) as u64;
    let sectors_per_cluster = boot[13] as u64;
    let mft_lcn = read_u64_le(&boot, 48);
    let raw_clusters_per_mft_record = read_i8(&boot, 64);

    if ![512u64, 1024, 2048, 4096].contains(&bytes_per_sector)
        || sectors_per_cluster == 0
        || (sectors_per_cluster & (sectors_per_cluster - 1)) != 0
    {
        return Ok(None);
    }
    let bytes_per_cluster = bytes_per_sector.saturating_mul(sectors_per_cluster);
    let mft_record_size: u64 = if raw_clusters_per_mft_record > 0 {
        raw_clusters_per_mft_record as u64 * bytes_per_cluster
    } else {
        1u64 << (raw_clusters_per_mft_record.unsigned_abs() & 0x1f)
    };
    if !(512..=4096).contains(&mft_record_size) {
        return Ok(None);
    }

    let part_offset = partition.start_lba.saturating_mul(device.sector_size);
    let mft_offset = part_offset.saturating_add(mft_lcn.saturating_mul(bytes_per_cluster));
    let record6_offset = mft_offset.saturating_add(6u64.saturating_mul(mft_record_size));
    let mut record =
        device.read_bytes_labeled(record6_offset, mft_record_size, "NTFS_ALLOC_BITMAP", 1)?;
    if record.len() < mft_record_size as usize || &record[0..4] != b"FILE" {
        return Ok(None);
    }
    let (_fixed, fixup_warnings) = apply_usa_fixup(&mut record, bytes_per_sector);
    warnings.extend(fixup_warnings);

    // Recorrer atributos buscando el $DATA (0x80) no residente del $Bitmap.
    let first_attr = read_u16_le(&record, 20) as usize;
    let mut pos = first_attr;
    let mut bitmap_runs: Option<Vec<u8>> = None;
    let mut bitmap_size: u64 = 0;
    let mut iterations = 0usize;
    while pos + 8 <= record.len() && iterations < MAX_ATTR_ITERATIONS {
        iterations += 1;
        let attr_type = read_u32_le(&record, pos);
        if attr_type == 0xFFFF_FFFF {
            break;
        }
        let attr_len = read_u32_le(&record, pos + 4) as usize;
        if attr_len < 16 || pos.saturating_add(attr_len) > record.len() {
            break;
        }
        if attr_type == 0x80 && record[pos + 8] == 1 {
            let run_offset = read_u16_le(&record, pos + 32) as usize;
            if run_offset >= 64 && run_offset < attr_len {
                bitmap_runs = Some(record[pos + run_offset..pos + attr_len].to_vec());
                bitmap_size = read_u64_le(&record, pos + 48);
                break;
            }
        }
        pos += attr_len;
    }
    let Some(run_bytes) = bitmap_runs else {
        warnings.push("El registro $Bitmap (MFT#6) no tiene $DATA no residente.".to_string());
        return Ok(None);
    };

    let (extents, extent_warnings) = decode_bitmap_extents(
        &run_bytes,
        part_offset,
        bytes_per_cluster,
        partition.size_bytes,
    );
    warnings.extend(extent_warnings);
    if extents.is_empty() {
        return Ok(None);
    }

    let total_clusters = partition.size_bytes / bytes_per_cluster.max(1);
    if total_clusters == 0 {
        return Ok(None);
    }
    let expected_bitmap_bytes = total_clusters.div_ceil(8);
    // El tamaño declarado manda si es coherente; si no, se usa el esperado.
    let bitmap_bytes = if bitmap_size > 0 && bitmap_size <= expected_bitmap_bytes {
        bitmap_size
    } else {
        expected_bitmap_bytes
    };

    let mut cluster_ranges: Vec<(u64, u64)> = Vec::new();
    let mut run_start: Option<u64> = None;
    for extent in &extents {
        if extent.logical_offset >= bitmap_bytes {
            break;
        }
        match extent.physical_offset {
            None => {
                if let Some(start) = run_start.take() {
                    let end = extent.logical_offset.saturating_mul(8).min(total_clusters);
                    if end > start {
                        cluster_ranges.push((start, end));
                    }
                }
            }
            Some(physical) => {
                let mut consumed: u64 = 0;
                while consumed < extent.length {
                    let logical = extent.logical_offset.saturating_add(consumed);
                    if logical >= bitmap_bytes {
                        break;
                    }
                    let want = (bitmap_bytes - logical)
                        .min(16 * 1024 * 1024)
                        .min(extent.length - consumed);
                    let chunk = device.read_bytes_labeled(
                        physical.saturating_add(consumed),
                        want,
                        "NTFS_ALLOC_BITMAP",
                        1,
                    )?;
                    if chunk.is_empty() {
                        break;
                    }
                    for (i, byte) in chunk.iter().enumerate() {
                        let byte_logical = logical.saturating_add(i as u64);
                        if byte_logical >= bitmap_bytes {
                            break;
                        }
                        let base_cluster = byte_logical.saturating_mul(8);
                        for bit in 0..8u64 {
                            let cluster = base_cluster.saturating_add(bit);
                            if cluster >= total_clusters {
                                break;
                            }
                            if byte & (1u8 << bit) != 0 {
                                if run_start.is_none() {
                                    run_start = Some(cluster);
                                }
                            } else if let Some(start) = run_start.take() {
                                if cluster > start {
                                    cluster_ranges.push((start, cluster));
                                }
                            }
                        }
                    }
                    consumed = consumed.saturating_add(chunk.len() as u64);
                    if (chunk.len() as u64) < want {
                        break;
                    }
                }
            }
        }
    }
    if let Some(start) = run_start.take() {
        if total_clusters > start {
            cluster_ranges.push((start, total_clusters));
        }
    }

    let part_end = part_offset.saturating_add(partition.size_bytes);
    let device_end = device.size_bytes;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (start_cluster, end_cluster) in cluster_ranges {
        let start = part_offset.saturating_add(start_cluster.saturating_mul(bytes_per_cluster));
        let end = part_offset
            .saturating_add(end_cluster.saturating_mul(bytes_per_cluster))
            .min(part_end)
            .min(device_end);
        if end > start {
            ranges.push((start, end));
        }
    }
    if ranges.is_empty() {
        warnings.push("El $Bitmap no marca ningún clúster asignado.".to_string());
    }
    Ok(Some(crate::parsers::AllocationMapResult {
        ranges,
        warnings,
    }))
}

/// Resultado del parseo NTFS
#[derive(Debug, Default)]
pub struct NtfsParseResult {
    pub files: Vec<RecoveredFileEntry>,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn filetime_from_unix_ms(ms: i128) -> (u32, u32) {
        let ticks = ((ms + FILETIME_EPOCH_DIFF_MS) * 10_000) as u128;
        (ticks as u32, (ticks >> 32) as u32)
    }

    #[test]
    fn decode_data_runs_marks_sparse_holes_and_keeps_following_runs() {
        // Run sparse de 2 clústeres (header 0x01: len=1, off=0) seguido de un
        // run físico de 1 clúster (header 0x11) y terminador.
        let run_bytes = [0x01, 0x02, 0x11, 0x01, 0x05, 0x00];
        let (runs, warnings) = decode_data_runs(&run_bytes, 0, 4096, 1 << 30, false);
        assert!(warnings.is_empty());
        assert_eq!(runs.len(), 2);
        assert!(runs[0].is_sparse);
        assert_eq!(runs[0].byte_length, 8192);
        assert!(!runs[1].is_sparse);
        assert_eq!(runs[1].lcn, 5);
    }

    #[test]
    fn sparse_runs_reconstruct_zero_holes_without_shifting_data() {
        use crate::read_only::OpenOptions;

        let dir = std::env::temp_dir().join(format!(
            "zainder-sparse-ntfs-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("directorio temporal");
        let path = dir.join("sparse.img");
        let payload: Vec<u8> = (0..512).map(|i| (i % 251) as u8).collect();
        std::fs::write(&path, &payload).expect("escribir imagen");

        let opts = OpenOptions {
            sector_size: Some(512),
            known_size_bytes: Some(512),
            session_id: "sparse-ntfs-test".to_string(),
            target_label: "sparse-ntfs-test".to_string(),
            audit_sink_to_db: false,
        };
        let mut device =
            ReadOnlyBlockDevice::open(path.to_string_lossy().as_ref(), &opts).expect("abrir");

        let entry = RecoveredFileEntry {
            id: None,
            partition_index: 0,
            filesystem_type: FilesystemType::Ntfs,
            record_id: "sparse".to_string(),
            parent_record_id: String::new(),
            name: "sparse.bin".to_string(),
            full_path: "/sparse.bin".to_string(),
            is_directory: false,
            is_deleted: false,
            size_bytes: 1536,
            created_utc: None,
            modified_utc: None,
            recovery_confidence: RecoveryConfidence::ALTA,
            confidence_reason: String::new(),
            is_resident: false,
            data_runs: vec![
                DataRunExtent {
                    lcn: 0,
                    cluster_count: 2,
                    byte_offset: 0,
                    byte_length: 1024,
                    is_sparse: true,
                    is_compressed: false,
                },
                DataRunExtent {
                    lcn: 0,
                    cluster_count: 1,
                    byte_offset: 0,
                    byte_length: 512,
                    is_sparse: false,
                    is_compressed: false,
                },
            ],
            resident_base64: None,
            warnings: Vec::new(),
            category: None,
            detected_signature_mismatch: None,
        };

        let out = extract_ntfs_file_content(&mut device, &entry).expect("extraer");
        assert_eq!(out.len(), 1536);
        assert!(out[..1024].iter().all(|&b| b == 0));
        assert_eq!(&out[1024..], payload.as_slice());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Construye un sub-bloque LZNT1 comprimido formado solo por literales.
    fn lznt1_literal_subblock(literals: &[u8]) -> Vec<u8> {
        assert!(literals.len() <= 8);
        let mut payload = vec![0u8]; // tag: los 8 tokens son literales
        payload.extend_from_slice(literals);
        let total = 2 + payload.len();
        let header = ((total - 3) as u16) | 0x8000;
        let mut out = header.to_le_bytes().to_vec();
        out.extend_from_slice(&payload);
        out
    }

    #[test]
    fn lznt1_decompresses_literal_and_zero_fills_incomplete_subblock() {
        let sb = lznt1_literal_subblock(b"ABCDEFGH");
        let out = lznt1_decompress_unit(&sb, LZNT1_SUBBLOCK_BYTES);
        assert_eq!(out.len(), LZNT1_SUBBLOCK_BYTES);
        assert_eq!(&out[..8], b"ABCDEFGH");
        assert!(out[8..].iter().all(|&b| b == 0));
    }

    #[test]
    fn lznt1_decompresses_overlapping_phrase_token() {
        // Tag 0x04: literal 'A', literal 'B', frase con retroceso 2 y longitud 6.
        let payload = [0x04u8, b'A', b'B', 0x03, 0x10];
        let total = 2 + payload.len();
        let header = ((total - 3) as u16) | 0x8000;
        let mut sb = header.to_le_bytes().to_vec();
        sb.extend_from_slice(&payload);
        let out = lznt1_decompress_unit(&sb, LZNT1_SUBBLOCK_BYTES);
        assert_eq!(&out[..8], b"ABABABAB");
    }

    #[test]
    fn lznt1_copies_stored_uncompressed_subblock() {
        let mut sb = vec![0xff, 0x0f]; // cabecera sin bit de compresión
        let pattern: Vec<u8> = (0..LZNT1_SUBBLOCK_BYTES).map(|i| (i % 251) as u8).collect();
        sb.extend_from_slice(&pattern);
        let out = lznt1_decompress_unit(&sb, LZNT1_SUBBLOCK_BYTES);
        assert_eq!(out, pattern);
    }

    #[test]
    fn compressed_unit_with_sparse_tail_is_decompressed_then_zero_padded() {
        use crate::read_only::OpenOptions;

        let dir = std::env::temp_dir().join(format!(
            "zainder-lznt1-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("directorio temporal");
        let path = dir.join("compressed.img");

        // 512 B por clúster: la unidad completa son 8192 B. El primer clúster
        // guarda un sub-bloque comprimido con 8 literales y el resto queda a cero.
        let mut cluster = vec![0u8; 512];
        let sb = lznt1_literal_subblock(b"ABCDEFGH");
        cluster[..sb.len()].copy_from_slice(&sb);
        std::fs::write(&path, &cluster).expect("escribir imagen");

        let opts = OpenOptions {
            sector_size: Some(512),
            known_size_bytes: Some(512),
            session_id: "lznt1-unit-test".to_string(),
            target_label: "lznt1-unit-test".to_string(),
            audit_sink_to_db: false,
        };
        let mut device =
            ReadOnlyBlockDevice::open(path.to_string_lossy().as_ref(), &opts).expect("abrir");

        let entry = RecoveredFileEntry {
            id: None,
            partition_index: 0,
            filesystem_type: FilesystemType::Ntfs,
            record_id: "compressed".to_string(),
            parent_record_id: String::new(),
            name: "compressed.bin".to_string(),
            full_path: "/compressed.bin".to_string(),
            is_directory: false,
            is_deleted: false,
            size_bytes: 8192,
            created_utc: None,
            modified_utc: None,
            recovery_confidence: RecoveryConfidence::ALTA,
            confidence_reason: String::new(),
            is_resident: false,
            data_runs: vec![
                DataRunExtent {
                    lcn: 0,
                    cluster_count: 1,
                    byte_offset: 0,
                    byte_length: 512,
                    is_sparse: false,
                    is_compressed: true,
                },
                DataRunExtent {
                    lcn: 0,
                    cluster_count: 15,
                    byte_offset: 0,
                    byte_length: 7680,
                    is_sparse: true,
                    is_compressed: true,
                },
            ],
            resident_base64: None,
            warnings: Vec::new(),
            category: None,
            detected_signature_mismatch: None,
        };

        let out = extract_ntfs_file_content(&mut device, &entry).expect("extraer");
        assert_eq!(out.len(), 8192);
        assert_eq!(&out[..8], b"ABCDEFGH");
        assert!(out[8..].iter().all(|&b| b == 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn data_runs_over_limit_report_truncation_instead_of_silent_loss() {
        // 2053 runs válidos: el decodificador solo procesa MAX_DATA_RUNS y debe
        // avisar de que el resto del archivo queda sin mapear.
        let mut run_bytes = Vec::new();
        for _ in 0..(MAX_DATA_RUNS + 5) {
            run_bytes.extend_from_slice(&[0x11, 0x01, 0x01]);
        }
        let (runs, warnings) = decode_data_runs(&run_bytes, 0, 4096, u64::MAX, false);
        assert_eq!(runs.len(), MAX_DATA_RUNS);
        assert!(warnings
            .iter()
            .any(|w| w.contains("Data runs NTFS limitados")));
    }

    #[test]
    fn filetime_matches_js_to_iso_string() {
        let (lo, hi) = filetime_from_unix_ms(1_704_164_645_678);
        assert_eq!(
            filetime_to_iso(lo, hi).as_deref(),
            Some("2024-01-02T03:04:05.678Z")
        );

        // Fechas previas a 1970: `new Date(-1).toISOString()`.
        let (lo, hi) = filetime_from_unix_ms(-1);
        assert_eq!(
            filetime_to_iso(lo, hi).as_deref(),
            Some("1969-12-31T23:59:59.999Z")
        );

        // FILETIME 0 → null, como el TS.
        assert_eq!(filetime_to_iso(0, 0), None);
    }

    #[test]
    fn extracts_data_run_larger_than_one_read_chunk_completely() {
        use crate::read_only::OpenOptions;

        let dir = std::env::temp_dir().join(format!(
            "zainder-extract-ntfs-chunk-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("directorio temporal");
        let path = dir.join("big.img");
        // Un byte más que el tope de lectura por chunk: antes se truncaba.
        let size = 16 * 1024 * 1024 + 1;
        let mut data = vec![0u8; size];
        for (i, byte) in data.iter_mut().enumerate() {
            *byte = (i % 251) as u8;
        }
        std::fs::write(&path, &data).expect("escribir imagen");

        let opts = OpenOptions {
            sector_size: Some(512),
            known_size_bytes: Some(size as u64),
            session_id: "extract-ntfs-test".to_string(),
            target_label: "extract-ntfs-test".to_string(),
            audit_sink_to_db: false,
        };
        let mut device = ReadOnlyBlockDevice::open(path.to_string_lossy().as_ref(), &opts)
            .expect("abrir imagen");

        let entry = RecoveredFileEntry {
            id: None,
            partition_index: 0,
            filesystem_type: FilesystemType::Ntfs,
            record_id: "test".to_string(),
            parent_record_id: String::new(),
            name: "big.bin".to_string(),
            full_path: "/big.bin".to_string(),
            is_directory: false,
            is_deleted: false,
            size_bytes: size as u64,
            created_utc: None,
            modified_utc: None,
            recovery_confidence: RecoveryConfidence::ALTA,
            confidence_reason: String::new(),
            is_resident: false,
            data_runs: vec![DataRunExtent {
                lcn: 0,
                cluster_count: 1,
                byte_offset: 0,
                byte_length: size as u64,
                is_sparse: false,
                is_compressed: false,
            }],
            resident_base64: None,
            warnings: Vec::new(),
            category: None,
            detected_signature_mismatch: None,
        };

        let extracted = extract_ntfs_file_content(&mut device, &entry).expect("extraer");
        assert_eq!(extracted.len(), size);
        let chunk = 16 * 1024 * 1024;
        assert_eq!(extracted[chunk - 1], data[chunk - 1]);
        assert_eq!(extracted[chunk], data[chunk]);
        assert_eq!(extracted[size - 1], data[size - 1]);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
