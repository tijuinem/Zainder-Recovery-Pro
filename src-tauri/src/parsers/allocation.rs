//! Mapa de espacio no asignado para el carving de Nivel 4.
//!
//! Lee los mapas reales de asignación de cada partición reconocida
//! (`$Bitmap` de NTFS y tabla FAT32) y calcula qué rangos de bytes están
//! libres. El carving escanea solo esos rangos, de modo que no reconstruye
//! artefactos que pertenecen a archivos activos.
//!
//! El cálculo es *best-effort*: si un volumen no expone un mapa fiable
//! (BitLocker, exFAT, tabla corrupta, error de lectura) se escanea completo
//! para no perder datos recuperables.

use crate::contract::FilesystemType;
use crate::parsers::fat::{exfat_allocated_ranges, fat_allocated_ranges};
use crate::parsers::ntfs::ntfs_allocated_ranges;
use crate::parsers::partitions::parse_partitions;
use crate::read_only::ReadOnlyBlockDevice;

/// Si el espacio libre queda más fragmentado que esto, se prefiere escanear
/// todo el origen antes que lanzar decenas de miles de lecturas diminutas.
const MAX_SCAN_RANGES: usize = 50_000;

#[derive(Debug, Clone)]
pub struct UnallocatedMap {
    /// Rangos `[inicio, fin)` a escanear, en bytes absolutos.
    pub ranges: Vec<(u64, u64)>,
    pub warnings: Vec<String>,
    /// true si al menos una partición aportó un mapa de asignación real.
    pub mapped: bool,
    pub mapped_partitions: usize,
    pub allocated_bytes: u64,
    pub total_bytes: u64,
}

/// Construye el mapa de espacio no asignado del origen abierto.
pub fn build_unallocated_map(device: &mut ReadOnlyBlockDevice) -> UnallocatedMap {
    let total = device.size_bytes;
    let mut warnings: Vec<String> = Vec::new();

    let partitions = match parse_partitions(device) {
        Ok(result) => {
            warnings.extend(result.warnings);
            result.partitions
        }
        Err(err) => {
            warnings.push(format!(
                "No se pudo leer la tabla de particiones para el mapa de asignación: {}",
                err.message
            ));
            return whole_device(total, warnings, false);
        }
    };
    if partitions.is_empty() {
        warnings.push("Sin particiones reconocidas; se escanea todo el origen.".to_string());
        return whole_device(total, warnings, false);
    }

    let mut allocated: Vec<(u64, u64)> = Vec::new();
    let mut mapped_any = false;
    let mut mapped_partitions: usize = 0;
    for partition in &partitions {
        let label = format!(
            "Partición {} ({})",
            partition.partition_index, partition.volume_label
        );
        let result = match partition.filesystem_type {
            FilesystemType::Ntfs => ntfs_allocated_ranges(device, partition),
            FilesystemType::Fat32 => fat_allocated_ranges(device, partition),
            FilesystemType::Exfat => exfat_allocated_ranges(device, partition),
            _ => {
                warnings.push(format!(
                    "{label}: sin mapa de asignación disponible; se escanea completa."
                ));
                continue;
            }
        };
        match result {
            Ok(Some(mut part)) => {
                mapped_any = true;
                mapped_partitions = mapped_partitions.saturating_add(1);
                warnings.append(&mut part.warnings);
                allocated.extend(part.ranges);
            }
            Ok(None) => warnings.push(format!(
                "{label}: no se pudo leer el mapa de asignación; se escanea completa."
            )),
            Err(err) => warnings.push(format!(
                "{label}: error leyendo el mapa de asignación ({}); se escanea completa.",
                err.message
            )),
        }
    }

    if !mapped_any {
        return whole_device(total, warnings, false);
    }

    allocated.retain(|(start, end)| end > start && *start < total);
    allocated.sort_unstable_by_key(|(start, _)| *start);
    let allocated = merge_ranges(allocated, total);
    let allocated_bytes: u64 = allocated.iter().map(|(start, end)| end - start).sum();
    let ranges = invert_ranges(&allocated, total);

    if ranges.len() > MAX_SCAN_RANGES {
        warnings.push(format!(
            "El espacio libre está muy fragmentado ({} rangos); se escanea todo el origen.",
            ranges.len()
        ));
        return whole_device(total, warnings, true);
    }
    if ranges.is_empty() {
        warnings.push("No hay espacio no asignado; no se escanea ningún byte.".to_string());
    }

    UnallocatedMap {
        ranges,
        warnings,
        mapped: true,
        mapped_partitions,
        allocated_bytes,
        total_bytes: total,
    }
}

fn whole_device(total: u64, warnings: Vec<String>, mapped: bool) -> UnallocatedMap {
    UnallocatedMap {
        ranges: if total > 0 {
            vec![(0, total)]
        } else {
            Vec::new()
        },
        warnings,
        mapped,
        mapped_partitions: 0,
        allocated_bytes: 0,
        total_bytes: total,
    }
}

/// Ordena y fusiona rangos solapados o contiguos, recortándolos al tamaño.
fn merge_ranges(ranges: Vec<(u64, u64)>, total: u64) -> Vec<(u64, u64)> {
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (start, end) in ranges {
        let start = start.min(total);
        let end = end.min(total);
        if end <= start {
            continue;
        }
        match merged.last_mut() {
            Some((_, last_end)) if start <= *last_end => {
                if end > *last_end {
                    *last_end = end;
                }
            }
            _ => merged.push((start, end)),
        }
    }
    merged
}

/// Complemento de los rangos asignados dentro de `[0, total)`.
fn invert_ranges(allocated: &[(u64, u64)], total: u64) -> Vec<(u64, u64)> {
    let mut free = Vec::new();
    let mut cursor = 0u64;
    for (start, end) in allocated {
        if *start > cursor {
            free.push((cursor, (*start).min(total)));
        }
        cursor = cursor.max(*end);
        if cursor >= total {
            break;
        }
    }
    if cursor < total {
        free.push((cursor, total));
    }
    free
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{PartitionInfo, PartitionScheme};

    fn partition(start_lba: u64, sector_count: u64, fs: FilesystemType) -> PartitionInfo {
        PartitionInfo {
            id: None,
            partition_index: 0,
            scheme: PartitionScheme::MBR,
            start_lba,
            sector_count,
            size_bytes: sector_count * 512,
            type_code: "TEST".to_string(),
            type_description: "test".to_string(),
            filesystem_type: fs,
            volume_label: "TEST".to_string(),
            is_bootable: false,
            is_encrypted: false,
            parse_warnings: Vec::new(),
            volume_geometry: None,
        }
    }

    fn open(path: &std::path::Path) -> ReadOnlyBlockDevice {
        ReadOnlyBlockDevice::open(
            &path.to_string_lossy(),
            &crate::read_only::OpenOptions {
                sector_size: Some(512),
                known_size_bytes: None,
                session_id: "alloc-test".to_string(),
                target_label: "alloc-test".to_string(),
                audit_sink_to_db: false,
            },
        )
        .expect("abrir imagen de prueba")
    }

    fn temp_path(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "zainder-alloc-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    #[test]
    fn fat_allocation_map_excludes_allocated_clusters() {
        let path = temp_path("fat");
        let part_start: u64 = 2048;
        let part_sectors: u64 = 6000;
        let total_bytes = (part_start + part_sectors) * 512;
        let mut img = vec![0u8; total_bytes as usize];

        let vbr = (part_start * 512) as usize;
        img[vbr + 11..vbr + 13].copy_from_slice(&512u16.to_le_bytes());
        img[vbr + 13] = 8; // 4096 B/clúster
        img[vbr + 14..vbr + 16].copy_from_slice(&32u16.to_le_bytes()); // reservados
        img[vbr + 16] = 2; // 2 FATs
        img[vbr + 36..vbr + 40].copy_from_slice(&8u32.to_le_bytes()); // 8 sectores/FAT
        img[vbr + 82..vbr + 90].copy_from_slice(b"FAT32   ");
        img[vbr + 510..vbr + 512].copy_from_slice(&0xAA55u16.to_le_bytes());

        let fat = vbr + 32 * 512;
        let set = |img: &mut [u8], idx: usize, value: u32| {
            img[fat + idx * 4..fat + idx * 4 + 4].copy_from_slice(&value.to_le_bytes());
        };
        set(&mut img, 0, 0x0FFF_FFF8);
        set(&mut img, 1, 0x0FFF_FFFF);
        set(&mut img, 2, 0x0FFF_FFFF); // asignado
        set(&mut img, 3, 0x0FFF_FFFF); // asignado
        set(&mut img, 5, 0x0FFF_FFFF); // asignado
                                       // 4 y 6 quedan libres (0).

        std::fs::write(&path, &img).unwrap();
        let mut device = open(&path);
        let part = partition(part_start, part_sectors, FilesystemType::Fat32);
        let ranges = fat_allocated_ranges(&mut device, &part)
            .expect("leer mapa FAT")
            .expect("geometría válida")
            .ranges;

        let data_start = part_start + 32 + 2 * 8;
        let cluster = |c: u64| (data_start + (c - 2) * 8) * 512;
        // Los clústeres 2 y 3 son contiguos y se fusionan en un solo rango.
        assert_eq!(
            ranges,
            vec![(cluster(2), cluster(4)), (cluster(5), cluster(6))]
        );
        assert!(!ranges.iter().any(|(s, _)| *s == cluster(4)));
        assert!(!ranges.iter().any(|(s, _)| *s == cluster(6)));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn exfat_bitmap_map_excludes_allocated_clusters() {
        let path = temp_path("exfat");
        let part_start: u64 = 2048;
        let part_sectors: u64 = 6000;
        let total_bytes = (part_start + part_sectors) * 512;
        let mut img = vec![0u8; total_bytes as usize];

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

        // Bitmap: clústeres 2 y 3 (raíz y bitmap) y 10 asignados.
        let bitmap = cluster_offset(3) as usize;
        img[bitmap] = 0x03; // bits 0 y 1 -> clústeres 2 y 3
        img[bitmap + 1] = 0x01; // bit 8 -> clúster 10

        std::fs::write(&path, &img).unwrap();
        let mut device = open(&path);
        let part = partition(part_start, part_sectors, FilesystemType::Exfat);
        let ranges = exfat_allocated_ranges(&mut device, &part)
            .expect("leer bitmap exFAT")
            .expect("mapa disponible")
            .ranges;

        assert_eq!(
            ranges,
            vec![
                (cluster_offset(2), cluster_offset(4)),
                (cluster_offset(10), cluster_offset(11)),
            ]
        );

        let _ = std::fs::remove_file(&path);
    }

    fn encode_uint(value: u64) -> Vec<u8> {
        let mut out = Vec::new();
        let mut v = value;
        loop {
            out.push((v & 0xff) as u8);
            v >>= 8;
            if v == 0 {
                break;
            }
        }
        out
    }

    /// Construye un registro MFT 6 mínimo con un `$DATA` no residente de un
    /// único data run (suficiente para el parser del `$Bitmap`).
    fn build_bitmap_record(lcn: u64, cluster_count: u64, data_size: u64) -> Vec<u8> {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(b"FILE");
        rec[4..6].copy_from_slice(&48u16.to_le_bytes());
        rec[6..8].copy_from_slice(&3u16.to_le_bytes());
        rec[20..22].copy_from_slice(&56u16.to_le_bytes());
        rec[22..24].copy_from_slice(&1u16.to_le_bytes());
        rec[28..32].copy_from_slice(&1024u32.to_le_bytes());
        rec[44..48].copy_from_slice(&6u32.to_le_bytes());

        let len_bytes = encode_uint(cluster_count);
        let off_bytes = encode_uint(lcn);
        let mut run = Vec::new();
        run.push(((off_bytes.len() as u8) << 4) | (len_bytes.len() as u8));
        run.extend_from_slice(&len_bytes);
        run.extend_from_slice(&off_bytes);
        run.push(0);

        let off = 56usize;
        let attr_len = (64 + run.len()).div_ceil(8) * 8;
        rec[off..off + 4].copy_from_slice(&0x80u32.to_le_bytes());
        rec[off + 4..off + 8].copy_from_slice(&(attr_len as u32).to_le_bytes());
        rec[off + 8] = 1; // no residente
        rec[off + 32..off + 34].copy_from_slice(&64u16.to_le_bytes());
        rec[off + 48..off + 56].copy_from_slice(&data_size.to_le_bytes());
        rec[off + 64..off + 64 + run.len()].copy_from_slice(&run);
        rec[off + attr_len..off + attr_len + 4].copy_from_slice(&0xFFFF_FFFFu32.to_le_bytes());

        let usn: u16 = 0x1234;
        let w510 = u16::from_le_bytes([rec[510], rec[511]]);
        let w1022 = u16::from_le_bytes([rec[1022], rec[1023]]);
        rec[48..50].copy_from_slice(&usn.to_le_bytes());
        rec[50..52].copy_from_slice(&w510.to_le_bytes());
        rec[52..54].copy_from_slice(&w1022.to_le_bytes());
        rec[510..512].copy_from_slice(&usn.to_le_bytes());
        rec[1022..1024].copy_from_slice(&usn.to_le_bytes());
        rec
    }

    #[test]
    fn ntfs_bitmap_map_excludes_allocated_clusters() {
        let path = temp_path("ntfs");
        let part_start: u64 = 2048;
        let part_sectors: u64 = 6000;
        let total_bytes = (part_start + part_sectors) * 512;
        let mut img = vec![0u8; total_bytes as usize];

        let vbr = (part_start * 512) as usize;
        img[vbr + 3..vbr + 11].copy_from_slice(b"NTFS    ");
        img[vbr + 11..vbr + 13].copy_from_slice(&512u16.to_le_bytes());
        img[vbr + 13] = 8; // 4096 B/clúster
        img[vbr + 40..vbr + 48].copy_from_slice(&(part_sectors - 1).to_le_bytes());
        img[vbr + 48..vbr + 56].copy_from_slice(&4u64.to_le_bytes()); // $MFT en LCN 4
        img[vbr + 64] = (-10i8) as u8; // registro de 1024 B
        img[vbr + 510..vbr + 512].copy_from_slice(&0xAA55u16.to_le_bytes());

        let bytes_per_cluster: u64 = 4096;
        let total_clusters = part_sectors * 512 / bytes_per_cluster;
        let bitmap_bytes = total_clusters.div_ceil(8);
        let bitmap_lcn: u64 = 20;
        let mft = vbr + (4 * bytes_per_cluster) as usize;
        let record6 = mft + (6 * 1024) as usize;
        let record = build_bitmap_record(bitmap_lcn, 1, bitmap_bytes);
        img[record6..record6 + record.len()].copy_from_slice(&record);

        // Clústeres 0..4 y 10 asignados; el resto libres.
        let bitmap = vbr + (bitmap_lcn * bytes_per_cluster) as usize;
        img[bitmap] = 0x1F; // 0,1,2,3,4
        img[bitmap + 1] = 0x04; // 10

        std::fs::write(&path, &img).unwrap();
        let mut device = open(&path);
        let part = partition(part_start, part_sectors, FilesystemType::Ntfs);
        let ranges = ntfs_allocated_ranges(&mut device, &part)
            .expect("leer $Bitmap")
            .expect("mapa disponible")
            .ranges;

        let part_off = part_start * 512;
        assert_eq!(
            ranges,
            vec![
                (part_off, part_off + 5 * bytes_per_cluster),
                (
                    part_off + 10 * bytes_per_cluster,
                    part_off + 11 * bytes_per_cluster
                ),
            ]
        );

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unallocated_map_inverts_allocated_ranges() {
        let total = 1000u64;
        let allocated = vec![(100, 200), (400, 450)];
        let free = invert_ranges(&allocated, total);
        assert_eq!(free, vec![(0, 100), (200, 400), (450, 1000)]);

        let merged = merge_ranges(vec![(100, 200), (150, 250), (300, 350)], total);
        assert_eq!(merged, vec![(100, 250), (300, 350)]);
    }

    #[test]
    fn no_partition_map_falls_back_to_whole_device() {
        let path = temp_path("raw");
        let total = 64 * 1024u64;
        std::fs::write(&path, vec![0u8; total as usize]).unwrap();
        let mut device = open(&path);
        let map = build_unallocated_map(&mut device);
        assert!(!map.mapped);
        assert_eq!(map.ranges, vec![(0, total)]);
        let _ = std::fs::remove_file(&path);
    }
}
