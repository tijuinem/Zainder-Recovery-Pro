//! Puerto 1:1 de server/engine/parsers/fat32ExfatParser.ts
//! Parseo forense (solo lectura) de FAT32 (BPB/FAT/LFN) y exFAT (VBR/EntrySet).

use std::collections::HashSet;

use crate::contract::{
    DataRunExtent, FilesystemType, PartitionInfo, RecoveredFileEntry, RecoveryConfidence,
};
use crate::error::EngineResult;
use crate::read_only::ReadOnlyBlockDevice;

const MAX_CLUSTER_CHAIN: usize = 100_000;
const MAX_DIR_ENTRIES: usize = 16_384;

const FAT32_EOC: u64 = 0x0fff_fff8;
const EXFAT_EOC: u64 = 0xffff_fff8;
const MAX_FAT_BYTES: u64 = 8 * 1024 * 1024;

/// Equivalente a `{ files, warnings }` del TS.
#[derive(Debug, Clone)]
pub struct FatParseResult {
    pub files: Vec<RecoveredFileEntry>,
    pub warnings: Vec<String>,
}

#[derive(Debug, Default, Clone)]
struct ChainResult {
    runs: Vec<DataRunExtent>,
    warnings: Vec<String>,
}

// ---------------------------------------------------------------- helpers ---

/// Recupera `RecoveryConfidence`/`FilesystemType` por su literal de contrato
/// ("ALTA"…), en vez de depender del nombre de variante Rust del macro
/// `string_enum!`. Serializa exactamente igual que en el TS. Un literal
/// desconocido cae en `NULA` (máxima prudencia) en lugar de provocar un pánico.
fn conf(s: &str) -> RecoveryConfidence {
    match s {
        "ALTA" => RecoveryConfidence::ALTA,
        "MEDIA" => RecoveryConfidence::MEDIA,
        "BAJA" => RecoveryConfidence::BAJA,
        _ => RecoveryConfidence::NULA,
    }
}

fn read_u16_le(buf: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([buf[off], buf[off + 1]])
}

fn read_u32_le(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

fn is_dos_ws(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0b | 0x0c | b'\r' | b' ')
}

/// Días desde 1970-01-01 (algoritmo days_from_civil de H. Hinnant).
/// Emula el comportamiento de `Date.UTC` (componentes fuera de rango hacen
/// "rollover" en vez de fallar).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// decodeDosDateTime(): misma lógica y nullability; formato ISO-8601 con ms.
fn decode_dos_date_time(dos_date: u16, dos_time: u16) -> Option<String> {
    if dos_date == 0 {
        return None;
    }
    let year: i64 = 1980 + i64::from((dos_date >> 9) & 0x7f);
    let month: i64 = i64::from((dos_date >> 5) & 0x0f);
    let day: i64 = i64::from(dos_date & 0x1f);
    let hour: i64 = i64::from((dos_time >> 11) & 0x1f);
    let minute: i64 = i64::from((dos_time >> 5) & 0x3f);
    let second: i64 = i64::from(dos_time & 0x1f) * 2;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let epoch = days_from_civil(year, month, day) * 86_400 + hour * 3_600 + minute * 60 + second;
    use chrono::TimeZone;
    chrono::Utc
        .timestamp_opt(epoch, 0)
        .single()
        .map(|dt| dt.to_rfc3339_opts(chrono::SecondsFormat::Millis, true))
}

/// decodeShort83Name(): ASCII con bit alto enmascarado (como
/// Buffer.toString('ascii')), recorte de \\s+ final.
fn decode_short_83_name(raw: &[u8], is_deleted: bool) -> String {
    let mut bytes: Vec<u8> = raw.to_vec();
    if is_deleted && !bytes.is_empty() && bytes[0] == 0xe5 {
        bytes[0] = b'_';
    }
    let take = |from: usize, to: usize| -> String {
        let to = to.min(bytes.len());
        let from = from.min(to);
        let mut v: Vec<u8> = bytes[from..to].iter().map(|&b| b & 0x7f).collect();
        while v.last().is_some_and(|&b| is_dos_ws(b)) {
            v.pop();
        }
        String::from_utf8_lossy(&v).into_owned()
    };
    let stem = take(0, 8);
    let ext = take(8, 11);
    if ext.is_empty() {
        stem
    } else {
        format!("{stem}.{ext}")
    }
}

/// Convierte unidades UTF-16 (como String.fromCharCode de series de code
/// units): empareja surrogates; un surrogate suelto se sustituye por U+FFFD.
fn utf16_units_to_string(units: Vec<u16>) -> String {
    let mut out = String::with_capacity(units.len());
    let mut iter = units.into_iter();
    while let Some(u) = iter.next() {
        if (0xd800..0xdc00).contains(&u) {
            match iter.next() {
                Some(lo) if (0xdc00..0xe000).contains(&lo) => {
                    let c = (0x1_0000 + ((u32::from(u) - 0xd800) << 10)) | (u32::from(lo) - 0xdc00);
                    out.push(char::from_u32(c).unwrap_or('\u{fffd}'));
                }
                Some(lo) => {
                    out.push('\u{fffd}');
                    out.push(char::from_u32(u32::from(lo)).unwrap_or('\u{fffd}'));
                }
                None => out.push('\u{fffd}'),
            }
        } else if (0xdc00..0xe000).contains(&u) {
            out.push('\u{fffd}');
        } else {
            out.push(char::from_u32(u32::from(u)).unwrap_or('\u{fffd}'));
        }
    }
    out
}

fn utf16le_bytes_to_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    utf16_units_to_string(units)
}

/// decodeLfnSegment(): 26 bytes de UTF-16LE en los offsets clásicos de LFN.
fn decode_lfn_segment(entry: &[u8]) -> String {
    const OFFSETS: [usize; 13] = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
    let mut units = Vec::with_capacity(OFFSETS.len());
    for off in OFFSETS {
        if off + 2 > entry.len() {
            break;
        }
        let code = read_u16_le(entry, off);
        if code == 0x0000 || code == 0xffff {
            break;
        }
        units.push(code);
    }
    utf16_units_to_string(units)
}

/// Lectura parcial: devuelve solo los bytes realmente leídos (como readAt del
/// ReadOnlyBlockDevice TS, que puede devolver menos que lo pedido). Usa la
/// misma etiqueta de auditoría que el TS.
fn read_vec(
    device: &mut ReadOnlyBlockDevice,
    offset: u64,
    len: u64,
    operation_label: &str,
) -> EngineResult<Vec<u8>> {
    device.read_bytes_labeled(offset, len, operation_label, 1)
}

fn push_entry(files: &mut Vec<RecoveredFileEntry>, entry: RecoveredFileEntry) {
    files.push(entry);
}

// ------------------------------------------------------------------ FAT32 ---

struct Fat32Scanner<'a> {
    device: &'a mut ReadOnlyBlockDevice,
    data_area_offset_bytes: u64,
    partition_end_bytes: u64,
    bytes_per_cluster: u64,
    total_fat_entries: usize,
    fat_buf: Vec<u8>,
    visited_dirs: HashSet<u64>,
    total_entries_scanned: usize,
    files: Vec<RecoveredFileEntry>,
    warnings: Vec<String>,
    partition_index: i64,
    trim_likely_storage: bool,
}

impl<'a> Fat32Scanner<'a> {
    fn cluster_to_byte_offset(&self, cluster: u64) -> u64 {
        // `cluster` y la geometría pueden venir corruptos: saturar evita el
        // pánico por desbordamiento en builds debug y el chequeo de límites
        // posterior sigue rechazando el offset (queda en u64::MAX).
        self.data_area_offset_bytes.saturating_add(
            cluster
                .saturating_sub(2)
                .saturating_mul(self.bytes_per_cluster),
        )
    }

    /// collectClusterChain(): idéntico al TS (incluido el caso borrado 0xE5:
    /// la FAT pone a cero las entradas → run contiguo estimado por tamaño).
    ///
    /// `max_clusters` acota el recorrido de una cadena corrupta: para un
    /// archivo activo basta con los clústeres que cubren su tamaño, y para un
    /// directorio con los necesarios para `MAX_DIR_ENTRIES` entradas. Sin este
    /// tope, una FAT manipulada podía generar hasta `MAX_CLUSTER_CHAIN` runs
    /// aunque solo se fuese a leer una fracción.
    fn collect_cluster_chain(
        &mut self,
        start_cluster: u64,
        expected_size: u64,
        is_deleted: bool,
        max_clusters: usize,
    ) -> ChainResult {
        let mut result = ChainResult::default();
        if start_cluster < 2 || start_cluster >= self.total_fat_entries as u64 {
            return result;
        }

        let bpc = self.bytes_per_cluster;

        if is_deleted {
            let needed = expected_size.div_ceil(bpc).max(1);
            let byte_off = self.cluster_to_byte_offset(start_cluster);
            let byte_len = needed.saturating_mul(bpc);
            if byte_off.saturating_add(byte_len) <= self.partition_end_bytes {
                result.runs.push(DataRunExtent {
                    lcn: start_cluster,
                    cluster_count: needed,
                    byte_offset: byte_off,
                    byte_length: byte_len,
                    is_sparse: false,
                    is_compressed: false,
                });
            } else {
                result
                    .warnings
                    .push("Clúster inicial borrado excede los límites del volumen.".to_string());
            }
            return result;
        }

        let cap = max_clusters.max(1);
        // Recorremos un poco más allá del tamaño declarado (64 clústeres) para
        // seguir detectando ciclos/incoherencias, pero solo materializamos los
        // runs que el archivo necesita de verdad.
        let walk_limit = cap.saturating_add(64).min(MAX_CLUSTER_CHAIN);
        let mut visited: HashSet<u64> = HashSet::new();
        let mut curr = start_cluster;
        let mut steps = 0usize;
        while (2..FAT32_EOC).contains(&curr) && steps < walk_limit {
            if visited.contains(&curr) {
                result.warnings.push(format!(
                    "Ciclo infinito detectado en tabla FAT (clúster {curr}); recorrido detenido de forma segura."
                ));
                break;
            }
            visited.insert(curr);
            steps += 1;

            if result.runs.len() < cap {
                let byte_off = self.cluster_to_byte_offset(curr);
                if byte_off.saturating_add(bpc) > self.partition_end_bytes {
                    result.warnings.push(format!(
                        "Cadena FAT apunta fuera de los límites del volumen (clúster {curr})."
                    ));
                    break;
                }
                result.runs.push(DataRunExtent {
                    lcn: curr,
                    cluster_count: 1,
                    byte_offset: byte_off,
                    byte_length: bpc,
                    is_sparse: false,
                    is_compressed: false,
                });
            }

            if curr >= self.total_fat_entries as u64 {
                break;
            }
            let idx = (curr * 4) as usize;
            if idx + 4 > self.fat_buf.len() {
                break;
            }
            curr = u64::from(read_u32_le(&self.fat_buf, idx) & 0x0fff_ffff);
        }
        if cap > MAX_CLUSTER_CHAIN
            && result.runs.len() >= MAX_CLUSTER_CHAIN
            && (2..FAT32_EOC).contains(&curr)
        {
            result.warnings.push(format!(
                "Cadena FAT limitada a {} clústeres; el archivo puede quedar incompleto.",
                MAX_CLUSTER_CHAIN
            ));
        }
        result
    }

    /// scanDirectory(): recorrido iterativo de la cadena de directorios.
    fn scan_directory(&mut self, dir_cluster: u64, parent_path: &str, parent_id: &str) {
        if self.visited_dirs.contains(&dir_cluster) || self.total_entries_scanned >= MAX_DIR_ENTRIES
        {
            return;
        }
        self.visited_dirs.insert(dir_cluster);

        // Un directorio solo puede aportar `MAX_DIR_ENTRIES * 32` bytes útiles;
        // no hace falta recorrer más clústeres de los que los contienen.
        let max_dir_clusters = ((MAX_DIR_ENTRIES * 32) as u64)
            .div_ceil(self.bytes_per_cluster.max(1))
            .max(1)
            .min(usize::MAX as u64) as usize;
        let chain = self.collect_cluster_chain(
            dir_cluster,
            self.bytes_per_cluster,
            false,
            max_dir_clusters,
        );
        self.warnings.extend(chain.warnings);

        let mut lfn_stack: Vec<String> = Vec::new();
        for run in &chain.runs {
            if self.total_entries_scanned >= MAX_DIR_ENTRIES {
                break;
            }
            let cluster_data = match read_vec(
                self.device,
                run.byte_offset,
                run.byte_length,
                "FAT32_READ_DIR",
            ) {
                Ok(d) => d,
                Err(_) => continue,
            };
            let mut off: usize = 0;
            while off + 32 <= cluster_data.len() {
                if self.total_entries_scanned >= MAX_DIR_ENTRIES {
                    break;
                }
                self.total_entries_scanned += 1;

                let entry = &cluster_data[off..off + 32];
                let first_byte = entry[0];
                if first_byte == 0x00 {
                    return;
                }

                let attr = entry[11];
                if attr == 0x0f {
                    // Entrada LFN (puede ser 0xE5 si está borrada)
                    lfn_stack.insert(0, decode_lfn_segment(entry));
                    off += 32;
                    continue;
                }

                // Volume label
                if (attr & 0x08) != 0 {
                    lfn_stack.clear();
                    off += 32;
                    continue;
                }

                let is_deleted = first_byte == 0xe5;
                let short_name = decode_short_83_name(&entry[..11.min(entry.len())], is_deleted);
                if short_name == "." || short_name == ".." {
                    lfn_stack.clear();
                    off += 32;
                    continue;
                }

                let full_name = if !lfn_stack.is_empty() {
                    lfn_stack.concat()
                } else {
                    short_name.clone()
                };
                lfn_stack.clear();

                let is_directory = (attr & 0x10) != 0;
                let cluster_high = u32::from(read_u16_le(entry, 20));
                let cluster_low = u32::from(read_u16_le(entry, 26));
                let start_cluster = u64::from((cluster_high << 16) | cluster_low);
                let file_size = u64::from(read_u32_le(entry, 28));
                let created_utc =
                    decode_dos_date_time(read_u16_le(entry, 16), read_u16_le(entry, 14));
                let modified_utc =
                    decode_dos_date_time(read_u16_le(entry, 24), read_u16_le(entry, 22));

                let full_path = if parent_path == "/" {
                    format!("/{full_name}")
                } else {
                    format!("{parent_path}/{full_name}")
                };
                let record_id = format!(
                    "FAT32#{}",
                    if start_cluster != 0 {
                        start_cluster.to_string()
                    } else {
                        off.to_string()
                    }
                );

                let entry_runs = if !is_directory && start_cluster >= 2 {
                    let needed_clusters = file_size
                        .div_ceil(self.bytes_per_cluster.max(1))
                        .max(1)
                        .min(usize::MAX as u64) as usize;
                    self.collect_cluster_chain(
                        start_cluster,
                        file_size,
                        is_deleted,
                        needed_clusters,
                    )
                } else {
                    ChainResult::default()
                };

                let (recovery_confidence, confidence_reason) = if is_deleted {
                    if start_cluster < 2 {
                        (
                            conf("NULA"),
                            "Entrada borrada con clúster inicial borrado/cero.",
                        )
                    } else if self.trim_likely_storage {
                        (
                            conf("BAJA"),
                            "Entrada FAT32 borrada en unidad flash/SSD con posible TRIM.",
                        )
                    } else {
                        (
                            conf("MEDIA"),
                            "Entrada 0xE5 borrada con clúster inicial intacto (recuperación contigua estimada sin tabla FAT).",
                        )
                    }
                } else {
                    (
                        conf("ALTA"),
                        "Archivo FAT32 activo con cadena de clústeres íntegra.",
                    )
                };

                push_entry(
                    &mut self.files,
                    RecoveredFileEntry {
                        id: None,
                        partition_index: self.partition_index,
                        filesystem_type: FilesystemType::Fat32,
                        record_id: record_id.clone(),
                        parent_record_id: parent_id.to_string(),
                        name: full_name,
                        full_path: full_path.clone(),
                        is_directory,
                        is_deleted,
                        size_bytes: if is_directory { 0 } else { file_size },
                        created_utc,
                        modified_utc,
                        recovery_confidence,
                        confidence_reason: confidence_reason.to_string(),
                        is_resident: false,
                        data_runs: entry_runs.runs,
                        resident_base64: None,
                        warnings: entry_runs.warnings,
                        category: None,
                        detected_signature_mismatch: None,
                    },
                );

                if is_directory && !is_deleted && start_cluster >= 2 {
                    self.scan_directory(start_cluster, &full_path, &record_id);
                }

                off += 32;
            }
        }
    }
}

// ------------------------------------------------------------------- exFAT ---

struct ExfatScanner<'a> {
    device: &'a mut ReadOnlyBlockDevice,
    partition_end_bytes: u64,
    bytes_per_cluster: u64,
    cluster_count: u64,
    cluster_heap_offset_bytes: u64,
    max_fat_idx: usize,
    fat_buf: Vec<u8>,
    visited_dirs: HashSet<u64>,
    total_entries: usize,
    files: Vec<RecoveredFileEntry>,
    warnings: Vec<String>,
    partition_index: i64,
    trim_likely: bool,
}

impl<'a> ExfatScanner<'a> {
    fn cluster_to_byte_offset(&self, cluster: u64) -> u64 {
        // Igual que en FAT32: saturación defensiva ante clústeres/geometría
        // corruptos (un clúster casi EOC con 2^25 sectores desborda u64).
        self.cluster_heap_offset_bytes.saturating_add(
            cluster
                .saturating_sub(2)
                .saturating_mul(self.bytes_per_cluster),
        )
    }

    /// collectRuns(): idéntico al TS. `max_clusters` acota cadenas corruptas
    /// (archivo: clústeres que cubren su tamaño; directorio: los necesarios
    /// para `MAX_DIR_ENTRIES` entradas) para no retener hasta
    /// `MAX_CLUSTER_CHAIN` runs que nunca se van a leer.
    fn collect_runs(
        &mut self,
        first_cluster: u64,
        data_length: u64,
        no_fat_chain: bool,
        is_deleted: bool,
        max_clusters: usize,
    ) -> ChainResult {
        let mut result = ChainResult::default();
        if first_cluster < 2 || first_cluster > self.cluster_count + 1 {
            if data_length > 0 {
                result.warnings.push(format!(
                    "Clúster inicial exFAT fuera de rango ({first_cluster})."
                ));
            }
            return result;
        }

        let bpc = self.bytes_per_cluster;

        if no_fat_chain || is_deleted {
            let needed = ((data_length / bpc) + u64::from(data_length % bpc != 0)).max(1);
            let byte_off = self.cluster_to_byte_offset(first_cluster);
            let byte_len = needed.saturating_mul(bpc);
            if byte_off.saturating_add(byte_len) <= self.partition_end_bytes {
                result.runs.push(DataRunExtent {
                    lcn: first_cluster,
                    cluster_count: needed,
                    byte_offset: byte_off,
                    byte_length: byte_len,
                    is_sparse: false,
                    is_compressed: false,
                });
            } else {
                result
                    .warnings
                    .push("Extensión contigua exFAT excede los límites del volumen.".to_string());
            }
            return result;
        }

        let mut visited: HashSet<u64> = HashSet::new();
        let mut curr = first_cluster;
        let mut steps = 0usize;
        let cap = max_clusters.max(1);
        let walk_limit = cap.saturating_add(64).min(MAX_CLUSTER_CHAIN);
        while (2..EXFAT_EOC).contains(&curr) && steps < walk_limit {
            if visited.contains(&curr) {
                result.warnings.push(format!(
                    "Ciclo infinito detectado en cadena FAT exFAT (clúster {curr}); detenido de forma segura."
                ));
                break;
            }
            visited.insert(curr);
            steps += 1;
            if result.runs.len() < cap {
                let byte_off = self.cluster_to_byte_offset(curr);
                if byte_off.saturating_add(bpc) > self.partition_end_bytes {
                    result
                        .warnings
                        .push(format!("Clúster exFAT fuera de límites ({curr})."));
                    break;
                }
                result.runs.push(DataRunExtent {
                    lcn: curr,
                    cluster_count: 1,
                    byte_offset: byte_off,
                    byte_length: bpc,
                    is_sparse: false,
                    is_compressed: false,
                });
            }
            if curr >= self.max_fat_idx as u64 {
                break;
            }
            let idx = (curr * 4) as usize;
            if idx + 4 > self.fat_buf.len() {
                break;
            }
            curr = u64::from(read_u32_le(&self.fat_buf, idx));
        }
        if cap > MAX_CLUSTER_CHAIN
            && result.runs.len() >= MAX_CLUSTER_CHAIN
            && (2..EXFAT_EOC).contains(&curr)
        {
            result.warnings.push(format!(
                "Cadena FAT exFAT limitada a {} clústeres; el archivo puede quedar incompleto.",
                MAX_CLUSTER_CHAIN
            ));
        }
        result
    }

    /// scanExfatDir(): EntrySet completo (primary file + stream + names).
    fn scan_exfat_dir(&mut self, dir_cluster: u64, parent_path: &str, parent_id: &str) {
        if self.visited_dirs.contains(&dir_cluster) || self.total_entries >= MAX_DIR_ENTRIES {
            return;
        }
        self.visited_dirs.insert(dir_cluster);

        let max_dir_clusters = ((MAX_DIR_ENTRIES * 32) as u64)
            .div_ceil(self.bytes_per_cluster.max(1))
            .max(1)
            .min(usize::MAX as u64) as usize;
        let dir_runs = self.collect_runs(
            dir_cluster,
            self.bytes_per_cluster,
            false,
            false,
            max_dir_clusters,
        );
        self.warnings.extend(dir_runs.warnings);

        // Acotar la lectura del directorio: `collect_runs` puede devolver hasta
        // `MAX_CLUSTER_CHAIN` clústeres, así que acumular la cadena completa
        // antes de aplicar `MAX_DIR_ENTRIES` permitía un OOM con una cadena
        // corrupta. Como solo se procesan `MAX_DIR_ENTRIES` entradas de 32 B,
        // no hace falta retener más que eso.
        let max_dir_bytes = MAX_DIR_ENTRIES * 32;
        let mut all_dir_bytes: Vec<u8> = Vec::new();
        let mut dir_truncated = false;
        for r in &dir_runs.runs {
            let room = max_dir_bytes.saturating_sub(all_dir_bytes.len());
            if room == 0 {
                dir_truncated = true;
                break;
            }
            let to_read = r.byte_length.min(room as u64);
            match read_vec(self.device, r.byte_offset, to_read, "EXFAT_READ_DIR") {
                Ok(d) => all_dir_bytes.extend_from_slice(&d),
                Err(_) => continue,
            }
            if r.byte_length > to_read {
                dir_truncated = true;
            }
        }
        if dir_truncated {
            self.warnings.push(format!(
                "Directorio exFAT truncado a {} KiB para acotar memoria; pueden faltar entradas.",
                max_dir_bytes / 1024
            ));
        }

        let mut i: usize = 0;
        while i + 32 <= all_dir_bytes.len() && self.total_entries < MAX_DIR_ENTRIES {
            self.total_entries += 1;
            let entry = &all_dir_bytes[i..i + 32];
            let entry_type = entry[0];
            if entry_type == 0x00 {
                break;
            }

            let is_active_file = entry_type == 0x85;
            let is_deleted_file = entry_type == 0x05;

            if !is_active_file && !is_deleted_file {
                i += 32;
                continue;
            }

            let secondary_count = entry[1] as usize;
            let file_attribs = read_u16_le(entry, 4);
            let is_directory = (file_attribs & 0x10) != 0;
            let created_utc = decode_dos_date_time(read_u16_le(entry, 10), read_u16_le(entry, 8));
            let modified_utc = decode_dos_date_time(read_u16_le(entry, 14), read_u16_le(entry, 12));

            if secondary_count < 2 || i + (1 + secondary_count) * 32 > all_dir_bytes.len() {
                self.warnings.push(format!(
                    "Conjunto de entradas exFAT truncado en desplazamiento {i} (secondaryCount={secondary_count}); omitido de forma segura."
                ));
                i += 32;
                continue;
            }

            let stream_entry = &all_dir_bytes[i + 32..i + 64];
            let expected_stream_type: u8 = if is_active_file { 0xc0 } else { 0x40 };
            if stream_entry[0] != expected_stream_type {
                self.warnings.push(format!(
                    "Stream Extension exFAT inesperado (0x{:x}) en desplazamiento {}.",
                    stream_entry[0],
                    i + 32
                ));
                i += 32;
                continue;
            }

            let gen_flags = stream_entry[1];
            let no_fat_chain = (gen_flags & 0x02) != 0;
            let name_length = stream_entry[3] as usize;
            let first_cluster = u64::from(read_u32_le(stream_entry, 20));
            let data_length = u64::from_le_bytes([
                stream_entry[24],
                stream_entry[25],
                stream_entry[26],
                stream_entry[27],
                stream_entry[28],
                stream_entry[29],
                stream_entry[30],
                stream_entry[31],
            ]);

            let expected_name_type: u8 = if is_active_file { 0xc1 } else { 0x41 };
            let mut decoded_name = String::new();
            for s in 2..=secondary_count {
                let name_entry = &all_dir_bytes[i + s * 32..i + (s + 1) * 32];
                if name_entry[0] == expected_name_type {
                    decoded_name.push_str(&utf16le_bytes_to_string(&name_entry[2..32]));
                }
            }
            // decodedName.slice(0, nameLength): `nameLength` cuenta unidades UTF-16.
            let decoded_name: String = {
                let mut units: Vec<u16> = decoded_name.encode_utf16().collect();
                units.truncate(name_length);
                utf16_units_to_string(units)
            };

            let full_path = if parent_path == "/" {
                format!("/{decoded_name}")
            } else {
                format!("{parent_path}/{decoded_name}")
            };
            let record_id = format!(
                "EXFAT#{}",
                if first_cluster != 0 {
                    first_cluster.to_string()
                } else {
                    i.to_string()
                }
            );
            let run_info = if !is_directory {
                let needed_clusters = data_length
                    .div_ceil(self.bytes_per_cluster.max(1))
                    .max(1)
                    .min(usize::MAX as u64) as usize;
                self.collect_runs(
                    first_cluster,
                    data_length,
                    no_fat_chain,
                    is_deleted_file,
                    needed_clusters,
                )
            } else {
                ChainResult::default()
            };

            let (recovery_confidence, confidence_reason) = if is_deleted_file {
                if first_cluster < 2 {
                    (conf("NULA"), "Entrada exFAT borrada sin clúster inicial.")
                } else if self.trim_likely {
                    (
                        conf("BAJA"),
                        "Entrada exFAT borrada en almacenamiento flash/SD con posible TRIM.",
                    )
                } else if no_fat_chain {
                    (
                        conf("ALTA"),
                        "Entrada exFAT borrada contigua (NoFatChain=1); datos recuperables mientras no se sobrescriban.",
                    )
                } else {
                    (
                        conf("MEDIA"),
                        "Entrada exFAT borrada con recuperación contigua estimada.",
                    )
                }
            } else {
                (conf("ALTA"), "Archivo exFAT activo con entrada íntegra.")
            };

            push_entry(
                &mut self.files,
                RecoveredFileEntry {
                    id: None,
                    partition_index: self.partition_index,
                    filesystem_type: FilesystemType::Exfat,
                    record_id: record_id.clone(),
                    parent_record_id: parent_id.to_string(),
                    name: if decoded_name.is_empty() {
                        "(sin_nombre)".to_string()
                    } else {
                        decoded_name.clone()
                    },
                    full_path: full_path.clone(),
                    is_directory,
                    is_deleted: is_deleted_file,
                    size_bytes: if is_directory { 0 } else { data_length },
                    created_utc,
                    modified_utc,
                    recovery_confidence,
                    confidence_reason: confidence_reason.to_string(),
                    is_resident: false,
                    data_runs: run_info.runs,
                    resident_base64: None,
                    warnings: run_info.warnings,
                    category: None,
                    detected_signature_mismatch: None,
                },
            );

            if is_directory && !is_deleted_file && first_cluster >= 2 {
                self.scan_exfat_dir(first_cluster, &full_path, &record_id);
            }

            i += (1 + secondary_count) * 32;
        }
    }
}

// --------------------------------------------------------------- exports ---

/// parseFat32Partition()
pub fn parse_fat32_partition(
    device: &mut ReadOnlyBlockDevice,
    partition: &PartitionInfo,
    trim_likely: bool,
) -> EngineResult<FatParseResult> {
    let mut warnings: Vec<String> = Vec::new();

    let part_offset_bytes = partition.start_lba * device.sector_size;
    let vbr = device.read_sectors_labeled(partition.start_lba, 1, "FAT32_READ_BPB", 1)?;
    if vbr.len() < 512 {
        warnings.push("No se pudo leer el BPB de la partición FAT32.".to_string());
        return Ok(FatParseResult {
            files: Vec::new(),
            warnings,
        });
    }

    let bytes_per_sector = u64::from(read_u16_le(&vbr, 11));
    let sectors_per_cluster = u64::from(vbr[13]);
    let reserved_sectors = u64::from(read_u16_le(&vbr, 14));
    let num_fats = u64::from(vbr[16]);
    let sectors_per_fat32 = u64::from(read_u32_le(&vbr, 36));
    let root_cluster = u64::from(read_u32_le(&vbr, 44));

    if ![512, 1024, 2048, 4096].contains(&bytes_per_sector)
        || sectors_per_cluster == 0
        || sectors_per_fat32 == 0
        || root_cluster < 2
    {
        warnings.push("BPB FAT32 con geometría inválida o corrupta.".to_string());
        return Ok(FatParseResult {
            files: Vec::new(),
            warnings,
        });
    }

    let bytes_per_cluster = bytes_per_sector * sectors_per_cluster;
    let fat_offset_bytes = part_offset_bytes + reserved_sectors * bytes_per_sector;
    let fat_size_bytes = sectors_per_fat32 * bytes_per_sector;
    if fat_size_bytes > MAX_FAT_BYTES {
        warnings.push(format!(
            "Tabla FAT32 de {} MiB; solo se leen los primeros {} MiB. Los archivos cuyos clústeres caen fuera de ese tramo pueden no reconstruirse.",
            fat_size_bytes / (1024 * 1024),
            MAX_FAT_BYTES / (1024 * 1024)
        ));
    }
    let data_area_offset_bytes =
        part_offset_bytes + (reserved_sectors + num_fats * sectors_per_fat32) * bytes_per_sector;

    // FAT primaria (topada a 8 MiB por resiliencia, como en el TS)
    let fat_buf = read_vec(
        device,
        fat_offset_bytes,
        fat_size_bytes.min(MAX_FAT_BYTES),
        "FAT32_READ_FAT",
    )?;
    let total_fat_entries = fat_buf.len() / 4;

    let mut scanner = Fat32Scanner {
        device,
        partition_end_bytes: part_offset_bytes + partition.size_bytes,
        bytes_per_cluster,
        total_fat_entries,
        fat_buf,
        visited_dirs: HashSet::new(),
        total_entries_scanned: 0,
        files: Vec::new(),
        warnings,
        partition_index: partition.partition_index,
        trim_likely_storage: trim_likely,
        data_area_offset_bytes,
    };

    scanner.scan_directory(root_cluster, "/", &format!("FAT32#{root_cluster}"));

    if scanner.total_entries_scanned >= MAX_DIR_ENTRIES {
        scanner.warnings.push(format!(
            "Escaneo de directorios FAT32 limitado a {} entradas; pueden faltar archivos.",
            MAX_DIR_ENTRIES
        ));
    }

    Ok(FatParseResult {
        files: scanner.files,
        warnings: scanner.warnings,
    })
}

/// parseExfatPartition()
pub fn parse_exfat_partition(
    device: &mut ReadOnlyBlockDevice,
    partition: &PartitionInfo,
    trim_likely: bool,
) -> EngineResult<FatParseResult> {
    let mut warnings: Vec<String> = Vec::new();

    let part_offset_bytes = partition.start_lba * device.sector_size;
    let vbr = device.read_sectors_labeled(partition.start_lba, 1, "EXFAT_READ_VBR", 1)?;
    if vbr.len() < 512 || &vbr[3..11] != b"EXFAT   " {
        warnings.push("Cabecera VBR exFAT inválida.".to_string());
        return Ok(FatParseResult {
            files: Vec::new(),
            warnings,
        });
    }

    let fat_offset_sectors = u64::from(read_u32_le(&vbr, 80));
    let fat_length_sectors = u64::from(read_u32_le(&vbr, 84));
    let cluster_heap_offset_sectors = u64::from(read_u32_le(&vbr, 88));
    let cluster_count = u64::from(read_u32_le(&vbr, 92));
    let root_dir_cluster = u64::from(read_u32_le(&vbr, 96));
    let bytes_per_sector_shift = vbr[108];
    let sectors_per_cluster_shift = vbr[109];

    if !(9..=12).contains(&bytes_per_sector_shift) || sectors_per_cluster_shift > 25 {
        warnings.push("Desplazamientos de sector/clúster inválidos en VBR exFAT.".to_string());
        return Ok(FatParseResult {
            files: Vec::new(),
            warnings,
        });
    }

    let bytes_per_sector = 1u64 << bytes_per_sector_shift;
    let sectors_per_cluster = 1u64 << sectors_per_cluster_shift;
    let bytes_per_cluster = bytes_per_sector * sectors_per_cluster;
    let fat_offset_bytes = part_offset_bytes + fat_offset_sectors * bytes_per_sector;
    let exfat_fat_bytes = fat_length_sectors.saturating_mul(bytes_per_sector);
    if exfat_fat_bytes > MAX_FAT_BYTES {
        warnings.push(format!(
            "Tabla FAT exFAT de {} MiB; solo se leen los primeros {} MiB. Los archivos cuyos clústeres caen fuera de ese tramo pueden no reconstruirse.",
            exfat_fat_bytes / (1024 * 1024),
            MAX_FAT_BYTES / (1024 * 1024)
        ));
    }
    let cluster_heap_offset_bytes =
        part_offset_bytes + cluster_heap_offset_sectors * bytes_per_sector;

    let fat_buf = read_vec(
        device,
        fat_offset_bytes,
        (fat_length_sectors * bytes_per_sector).min(MAX_FAT_BYTES),
        "EXFAT_READ_FAT",
    )?;
    let max_fat_idx = fat_buf.len() / 4;

    let mut scanner = ExfatScanner {
        device,
        partition_end_bytes: part_offset_bytes + partition.size_bytes,
        bytes_per_cluster,
        cluster_count,
        cluster_heap_offset_bytes,
        max_fat_idx,
        fat_buf,
        visited_dirs: HashSet::new(),
        total_entries: 0,
        files: Vec::new(),
        warnings,
        partition_index: partition.partition_index,
        trim_likely,
    };

    scanner.scan_exfat_dir(root_dir_cluster, "/", &format!("EXFAT#{root_dir_cluster}"));

    if scanner.total_entries >= MAX_DIR_ENTRIES {
        scanner.warnings.push(format!(
            "Escaneo de directorios exFAT limitado a {} entradas; pueden faltar archivos.",
            MAX_DIR_ENTRIES
        ));
    }

    Ok(FatParseResult {
        files: scanner.files,
        warnings: scanner.warnings,
    })
}

/// Lee el bitmap de asignación de una partición exFAT y devuelve los rangos de
/// bytes **asignados** en coordenadas absolutas del dispositivo.
///
/// El bitmap se localiza en el directorio raíz mediante la entrada
/// `Allocation Bitmap` (tipo 0x81), que apunta a su primer clúster y longitud.
/// `Ok(None)` significa que no hay un mapa fiable (sin entrada 0x81, geometría
/// inválida) y el llamador debe escanear la partición completa.
pub fn exfat_allocated_ranges(
    device: &mut ReadOnlyBlockDevice,
    partition: &PartitionInfo,
) -> EngineResult<Option<crate::parsers::AllocationMapResult>> {
    let mut warnings: Vec<String> = Vec::new();
    let part_offset = partition.start_lba.saturating_mul(device.sector_size);
    let vbr = device.read_sectors_labeled(partition.start_lba, 1, "EXFAT_ALLOC_VBR", 1)?;
    if vbr.len() < 512 || &vbr[3..11] != b"EXFAT   " {
        return Ok(None);
    }

    let fat_offset_sectors = u64::from(read_u32_le(&vbr, 80));
    let fat_length_sectors = u64::from(read_u32_le(&vbr, 84));
    let cluster_heap_offset_sectors = u64::from(read_u32_le(&vbr, 88));
    let cluster_count = u64::from(read_u32_le(&vbr, 92));
    let root_dir_cluster = u64::from(read_u32_le(&vbr, 96));
    let bytes_per_sector_shift = vbr[108];
    let sectors_per_cluster_shift = vbr[109];
    if !(9..=12).contains(&bytes_per_sector_shift)
        || sectors_per_cluster_shift > 25
        || cluster_count == 0
    {
        return Ok(None);
    }

    let bytes_per_sector = 1u64 << bytes_per_sector_shift;
    let bytes_per_cluster = bytes_per_sector << sectors_per_cluster_shift;
    if bytes_per_cluster == 0 {
        return Ok(None);
    }
    let cluster_heap_offset =
        part_offset.saturating_add(cluster_heap_offset_sectors.saturating_mul(bytes_per_sector));
    let fat_offset =
        part_offset.saturating_add(fat_offset_sectors.saturating_mul(bytes_per_sector));
    let fat_buf = read_vec(
        device,
        fat_offset,
        fat_length_sectors
            .saturating_mul(bytes_per_sector)
            .min(MAX_FAT_BYTES),
        "EXFAT_ALLOC_FAT",
    )?;
    let max_fat_idx = fat_buf.len() / 4;

    let cluster_to_offset = |c: u64| {
        cluster_heap_offset.saturating_add(c.saturating_sub(2).saturating_mul(bytes_per_cluster))
    };

    // Localizar la entrada Allocation Bitmap (0x81) en el directorio raíz.
    let mut bitmap: Option<(u64, u64)> = None;
    let mut curr = root_dir_cluster;
    let mut visited: HashSet<u64> = HashSet::new();
    let mut steps = 0usize;
    let max_dir_read = 4 * 1024 * 1024u64;
    while (2..EXFAT_EOC).contains(&curr) && steps < 4096 && bitmap.is_none() {
        if !visited.insert(curr) {
            warnings.push(format!(
                "Ciclo en el directorio raíz exFAT (clúster {curr}); detenido de forma segura."
            ));
            break;
        }
        steps += 1;
        if curr > cluster_count + 1 {
            break;
        }
        let off = cluster_to_offset(curr);
        let want = bytes_per_cluster.min(max_dir_read);
        let buf = device.read_bytes_labeled(off, want, "EXFAT_ALLOC_ROOT", 1)?;
        if buf.len() < 32 {
            break;
        }
        let mut i = 0usize;
        while i + 32 <= buf.len() {
            let entry_type = buf[i];
            if entry_type == 0x00 {
                break;
            }
            if entry_type == 0x81 {
                let first = u64::from(read_u32_le(&buf, i + 20));
                let len = u64::from_le_bytes([
                    buf[i + 24],
                    buf[i + 25],
                    buf[i + 26],
                    buf[i + 27],
                    buf[i + 28],
                    buf[i + 29],
                    buf[i + 30],
                    buf[i + 31],
                ]);
                if first >= 2 && first <= cluster_count + 1 && len > 0 {
                    bitmap = Some((first, len));
                }
                break;
            }
            i += 32;
        }
        if bitmap.is_some() {
            break;
        }
        // Siguiente clúster del directorio raíz según la tabla FAT.
        let idx = (curr * 4) as usize;
        if curr >= max_fat_idx as u64 || idx + 4 > fat_buf.len() {
            break;
        }
        curr = u64::from(read_u32_le(&fat_buf, idx));
    }

    let Some((bitmap_cluster, bitmap_len)) = bitmap else {
        warnings.push(
            "No se encontró la entrada Allocation Bitmap (0x81) en el directorio raíz exFAT."
                .to_string(),
        );
        return Ok(None);
    };

    // Recorrer el bitmap por chunks. El bit 0 corresponde al clúster 2.
    let bitmap_offset = cluster_to_offset(bitmap_cluster);
    let expected_bytes = cluster_count.div_ceil(8).max(1);
    let bitmap_bytes = bitmap_len.min(expected_bytes);
    let mut cluster_ranges: Vec<(u64, u64)> = Vec::new();
    let mut run_start: Option<u64> = None;
    let mut consumed: u64 = 0;
    while consumed < bitmap_bytes {
        let want = (bitmap_bytes - consumed).min(16 * 1024 * 1024);
        let chunk = device.read_bytes_labeled(
            bitmap_offset.saturating_add(consumed),
            want,
            "EXFAT_ALLOC_BITMAP",
            1,
        )?;
        if chunk.is_empty() {
            break;
        }
        for (i, byte) in chunk.iter().enumerate() {
            let byte_index = consumed.saturating_add(i as u64);
            if byte_index >= bitmap_bytes {
                break;
            }
            for bit in 0..8u64 {
                let cluster = byte_index
                    .saturating_mul(8)
                    .saturating_add(bit)
                    .saturating_add(2);
                if cluster >= cluster_count.saturating_add(2) {
                    continue;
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
    if let Some(start) = run_start.take() {
        let end = cluster_count.saturating_add(2);
        if end > start {
            cluster_ranges.push((start, end));
        }
    }

    let part_end = part_offset.saturating_add(partition.size_bytes);
    let device_end = device.size_bytes;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (start_cluster, end_cluster) in cluster_ranges {
        let start = cluster_to_offset(start_cluster);
        let end = cluster_to_offset(end_cluster).min(part_end).min(device_end);
        if end > start {
            ranges.push((start, end));
        }
    }
    if ranges.is_empty() {
        warnings.push("El bitmap exFAT no marca ningún clúster asignado.".to_string());
    }
    Ok(Some(crate::parsers::AllocationMapResult {
        ranges,
        warnings,
    }))
}

/// Lee la tabla FAT de una partición FAT32 y devuelve los rangos de bytes
/// **asignados** en coordenadas absolutas del dispositivo.
///
/// `Ok(None)` significa que la geometría no es fiable y el llamador debe
/// escanear la partición completa para no perder datos recuperables.
pub fn fat_allocated_ranges(
    device: &mut ReadOnlyBlockDevice,
    partition: &PartitionInfo,
) -> EngineResult<Option<crate::parsers::AllocationMapResult>> {
    let mut warnings: Vec<String> = Vec::new();
    let boot = device.read_sectors_labeled(partition.start_lba, 1, "FAT_ALLOC_BOOT", 1)?;
    if boot.len() < 512 {
        return Ok(None);
    }

    let bytes_per_sector = read_u16_le(&boot, 11) as u64;
    let sectors_per_cluster = boot[13] as u64;
    let reserved_sectors = read_u16_le(&boot, 14) as u64;
    let num_fats = boot[16] as u64;
    let fat_size_sectors = read_u32_le(&boot, 36) as u64;
    if !matches!(bytes_per_sector, 512 | 1024 | 2048 | 4096)
        || sectors_per_cluster == 0
        || reserved_sectors == 0
        || num_fats == 0
        || fat_size_sectors == 0
    {
        return Ok(None);
    }

    let total_sectors = if partition.sector_count > 0 {
        partition.sector_count
    } else {
        read_u32_le(&boot, 32) as u64
    };
    let data_start_sector =
        reserved_sectors.saturating_add(num_fats.saturating_mul(fat_size_sectors));
    if total_sectors <= data_start_sector {
        return Ok(None);
    }
    let cluster_count = (total_sectors - data_start_sector) / sectors_per_cluster;
    if cluster_count == 0 {
        return Ok(None);
    }

    let part_offset = partition.start_lba.saturating_mul(device.sector_size);
    let fat_offset = part_offset.saturating_add(reserved_sectors.saturating_mul(bytes_per_sector));
    let fat_bytes = fat_size_sectors.saturating_mul(bytes_per_sector);
    // Los clústeres válidos van de 2 a cluster_count + 1 (índices 0 y 1 son
    // reservados), así que solo se inspeccionan esas entradas.
    let max_entries = (fat_bytes / 4).min(cluster_count.saturating_add(2));

    let mut cluster_ranges: Vec<(u64, u64)> = Vec::new();
    let mut run_start: Option<u64> = None;
    let mut entry_index: u64 = 0;
    while entry_index < max_entries {
        let remaining_entries = max_entries - entry_index;
        let entries_this_chunk = remaining_entries.min((16 * 1024 * 1024) / 4);
        let want = entries_this_chunk.saturating_mul(4);
        let byte_offset = fat_offset.saturating_add(entry_index.saturating_mul(4));
        let chunk = device.read_bytes_labeled(byte_offset, want, "FAT_ALLOC_TABLE", 1)?;
        if chunk.len() < 4 {
            break;
        }
        let entries_read = (chunk.len() / 4) as u64;
        for i in 0..entries_read {
            let idx = entry_index + i;
            let base = (i as usize) * 4;
            let value = u32::from_le_bytes([
                chunk[base],
                chunk[base + 1],
                chunk[base + 2],
                chunk[base + 3],
            ]);
            let masked = value & 0x0FFF_FFFF;
            // 0 = libre; 0x0FFFFFF7 = clúster defectuoso. El resto (cadena o
            // EOC) está asignado.
            let allocated = idx >= 2 && masked != 0 && masked != 0x0FFF_FFF7;
            if allocated {
                if run_start.is_none() {
                    run_start = Some(idx);
                }
            } else if let Some(start) = run_start.take() {
                if idx > start {
                    cluster_ranges.push((start, idx));
                }
            }
        }
        entry_index = entry_index.saturating_add(entries_read);
        if entries_read < entries_this_chunk {
            break;
        }
    }
    if let Some(start) = run_start.take() {
        let end = cluster_count.saturating_add(2);
        if end > start {
            cluster_ranges.push((start, end));
        }
    }

    let part_end = part_offset.saturating_add(partition.size_bytes);
    let device_end = device.size_bytes;
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for (start_cluster, end_cluster) in cluster_ranges {
        let start_sector = data_start_sector.saturating_add(
            start_cluster
                .saturating_sub(2)
                .saturating_mul(sectors_per_cluster),
        );
        let end_sector = data_start_sector.saturating_add(
            end_cluster
                .saturating_sub(2)
                .saturating_mul(sectors_per_cluster),
        );
        let start = part_offset.saturating_add(start_sector.saturating_mul(bytes_per_sector));
        let end = part_offset
            .saturating_add(end_sector.saturating_mul(bytes_per_sector))
            .min(part_end)
            .min(device_end);
        if end > start {
            ranges.push((start, end));
        }
    }
    if ranges.is_empty() {
        warnings.push("La tabla FAT no marca ningún clúster asignado.".to_string());
    }
    Ok(Some(crate::parsers::AllocationMapResult {
        ranges,
        warnings,
    }))
}

/// extractClusterRunsContent()
/// Tope de lectura por chunk. Coincide con `MAX_READ_CHUNK` del dispositivo,
/// pero se repite aquí para consumir un `data run` completo de varios GiB en
/// lugar de truncarlo en la primera lectura.
const EXTRACT_CHUNK_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(test)]
pub fn extract_cluster_runs_content(
    device: &mut ReadOnlyBlockDevice,
    entry: &RecoveredFileEntry,
) -> EngineResult<Vec<u8>> {
    let mut chunks: Vec<u8> = Vec::new();
    stream_cluster_runs_content(device, entry, &mut |chunk| {
        chunks.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(chunks)
}

/// Extrae el contenido entregándolo por chunks al `sink`, sin acumular el
/// archivo completo en memoria. Recorre cada `data run` hasta agotarlo,
/// pidiendo como máximo `EXTRACT_CHUNK_BYTES` por lectura.
pub fn stream_cluster_runs_content(
    device: &mut ReadOnlyBlockDevice,
    entry: &RecoveredFileEntry,
    sink: &mut dyn FnMut(&[u8]) -> EngineResult<()>,
) -> EngineResult<u64> {
    if entry.data_runs.is_empty() || entry.size_bytes == 0 {
        return Ok(0);
    }

    let mut written: u64 = 0;
    let mut remaining: u64 = entry.size_bytes;
    for run in &entry.data_runs {
        if remaining == 0 {
            break;
        }
        let mut run_remaining = remaining.min(run.byte_length);
        let mut offset = run.byte_offset;
        while run_remaining > 0 {
            let want = run_remaining.min(EXTRACT_CHUNK_BYTES);
            let data = read_vec(device, offset, want, "EXTRACT_CLUSTER_RUN")?;
            let n = data.len() as u64;
            if n == 0 {
                break;
            }
            sink(&data)?;
            written = written.saturating_add(n);
            remaining = remaining.saturating_sub(n);
            run_remaining = run_remaining.saturating_sub(n);
            offset = offset.saturating_add(n);
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn confidence_literal_mapping_is_total_and_defaults_to_nula() {
        assert_eq!(conf("ALTA"), RecoveryConfidence::ALTA);
        assert_eq!(conf("MEDIA"), RecoveryConfidence::MEDIA);
        assert_eq!(conf("BAJA"), RecoveryConfidence::BAJA);
        assert_eq!(conf("NULA"), RecoveryConfidence::NULA);
        // Cualquier literal inesperado no debe provocar pánico.
        assert_eq!(conf("DESCONOCIDA"), RecoveryConfidence::NULA);
        assert_eq!(conf("\"ALTA\""), RecoveryConfidence::NULA);
    }

    #[test]
    fn decode_dos_datetime_matches_js_iso_string() {
        // 2024-05-15 12:34:56
        let dos_date: u16 = ((2024 - 1980) << 9) | (5 << 5) | 15;
        let dos_time: u16 = (12 << 11) | (34 << 5) | (56 / 2);
        assert_eq!(
            decode_dos_date_time(dos_date, dos_time).as_deref(),
            Some("2024-05-15T12:34:56.000Z")
        );
        assert_eq!(decode_dos_date_time(0, 0), None);
    }

    #[test]
    fn short_83_name_masks_high_bit_and_restores_deleted_marker() {
        let mut raw = [b' '; 11];
        raw[0] = 0xe5;
        raw[1] = b'A';
        raw[8] = b'T';
        raw[9] = b'X';
        raw[10] = b'T';
        assert_eq!(decode_short_83_name(&raw, true), "_A.TXT");
        // Byte > 0x7F se enmascara como Buffer.toString('ascii').
        let mut raw2 = [b' '; 11];
        raw2[0] = 0xc1; // 'A' con bit alto
        raw2[1] = b'B';
        assert_eq!(decode_short_83_name(&raw2, false), "AB");
    }

    #[test]
    fn extracts_data_run_larger_than_one_read_chunk_completely() {
        use crate::read_only::OpenOptions;

        let dir = std::env::temp_dir().join(format!(
            "zainder-extract-chunk-{}-{}",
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
            session_id: "extract-test".to_string(),
            target_label: "extract-test".to_string(),
            audit_sink_to_db: false,
        };
        let mut device = ReadOnlyBlockDevice::open(path.to_string_lossy().as_ref(), &opts)
            .expect("abrir imagen");

        let entry = RecoveredFileEntry {
            id: None,
            partition_index: 0,
            filesystem_type: FilesystemType::Fat32,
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

        let extracted = extract_cluster_runs_content(&mut device, &entry).expect("extraer");
        assert_eq!(extracted.len(), size);
        let chunk = 16 * 1024 * 1024;
        assert_eq!(extracted[chunk - 1], data[chunk - 1]);
        assert_eq!(extracted[chunk], data[chunk]);
        assert_eq!(extracted[size - 1], data[size - 1]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn cluster_chain_materializes_only_needed_runs_but_detects_cycles() {
        use crate::read_only::OpenOptions;

        let dir = std::env::temp_dir().join(format!(
            "zainder-fat-chain-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("directorio temporal");
        let path = dir.join("fat.img");
        std::fs::write(&path, vec![0u8; 4096]).expect("escribir imagen mínima");
        let opts = OpenOptions {
            sector_size: Some(512),
            known_size_bytes: Some(4096),
            session_id: "fat-chain-test".to_string(),
            target_label: "fat-chain-test".to_string(),
            audit_sink_to_db: false,
        };
        let mut device = ReadOnlyBlockDevice::open(path.to_string_lossy().as_ref(), &opts)
            .expect("abrir imagen mínima");

        // FAT de 64 entradas: cadena 2 -> 3 -> 4 -> 5 -> 6 -> EOC.
        let mut fat_buf = vec![0u8; 64 * 4];
        for i in 0..64 {
            fat_buf[i * 4..i * 4 + 4].copy_from_slice(&0x0fff_ffffu32.to_le_bytes());
        }
        for (from, to) in [(2usize, 3u32), (3, 4), (4, 5), (5, 6)] {
            fat_buf[from * 4..from * 4 + 4].copy_from_slice(&to.to_le_bytes());
        }

        let mut scanner = Fat32Scanner {
            device: &mut device,
            data_area_offset_bytes: 0,
            partition_end_bytes: 1 << 20,
            bytes_per_cluster: 512,
            total_fat_entries: 64,
            fat_buf,
            visited_dirs: std::collections::HashSet::new(),
            total_entries_scanned: 0,
            files: Vec::new(),
            warnings: Vec::new(),
            partition_index: 0,
            trim_likely_storage: false,
        };

        // Una cadena más larga que el tamaño declarado solo materializa los
        // clústeres que el archivo necesita (1 KiB = 2 clústeres de 512 B).
        let chain = scanner.collect_cluster_chain(2, 1024, false, 2);
        assert_eq!(
            chain.runs.iter().map(|r| r.lcn).collect::<Vec<_>>(),
            vec![2, 3]
        );
        assert!(chain.warnings.is_empty());

        // El recorte no oculta un ciclo: se sigue detectando y avisando.
        scanner.fat_buf[2 * 4..2 * 4 + 4].copy_from_slice(&3u32.to_le_bytes());
        scanner.fat_buf[3 * 4..3 * 4 + 4].copy_from_slice(&2u32.to_le_bytes());
        let cyclic = scanner.collect_cluster_chain(2, 512, false, 1);
        assert_eq!(cyclic.runs.len(), 1);
        assert!(
            cyclic.warnings.iter().any(|w| w.contains("Ciclo infinito")),
            "se esperaba aviso de ciclo, obtenido: {:?}",
            cyclic.warnings
        );

        drop(scanner);
        device.close();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
