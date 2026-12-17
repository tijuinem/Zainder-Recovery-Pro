//! Fuzzing determinista y acotado de los parsers binarios (MBR/EBR/GPT/NTFS/
//! FAT32/exFAT) **sin crates externos**.
//!
//! Estrategia:
//! - Se parte del corpus LAB real (6 imágenes sintéticas) y se mutan bytes de
//!   forma pseudoaleatoria con un PRNG xorshift64 propio y semillas fijas, de
//!   modo que cada ejecución prueba exactamente los mismos casos.
//! - Se añaden imágenes de bytes aleatorios y casos "hostiles" construidos a
//!   mano que llevan los campos de geometría a valores extremos (LCN/clúster
//!   gigantes, tablas GPT absurdas, ciclos EBR, etc.).
//! - Cada caso se escribe en un archivo temporal reutilizado y se abre con
//!   `ReadOnlyBlockDevice`; el test falla si cualquier parser entra en pánico.
//!   Devolver `Err` o acumular warnings es un resultado válido.
//!
//! Los parsers no deben colgarse: todas sus iteraciones tienen cotas
//! (`MAX_EBR_CHAIN`, `MAX_GPT_ENTRIES`, `MAX_ATTR_ITERATIONS`, `MAX_DIR_ENTRIES`,
//! `MAX_CLUSTER_CHAIN`, ...). Este test es la red de seguridad de esas cotas.

use std::path::Path;

use crate::contract::{DeviceInterfaceType, DiskDevice, FilesystemType};
use crate::read_only::{OpenOptions, ReadOnlyBlockDevice};
use crate::test_image::{ensure_lab_sample_images, LAB_SAMPLES};

use super::{deep, fat, ntfs, partitions};

/// Casos mutados por cada imagen del corpus LAB.
const MUTATIONS_PER_SAMPLE: usize = 40;
/// Imágenes de bytes completamente aleatorios.
const RANDOM_CASES: usize = 96;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        // xorshift64 no puede quedarse en cero.
        Self(seed | 1)
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn range(&mut self, n: usize) -> usize {
        if n == 0 {
            0
        } else {
            (self.next_u64() % n as u64) as usize
        }
    }
}

fn temp_dir(tag: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "zainder-fuzz-{}-{}-{}",
        tag,
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ))
}

fn open_device(path: &Path) -> ReadOnlyBlockDevice {
    let size = std::fs::metadata(path)
        .expect("metadata del caso de fuzzing")
        .len();
    let opts = OpenOptions {
        sector_size: Some(512),
        known_size_bytes: Some(size),
        session_id: "fuzz-session".to_string(),
        target_label: "fuzz-target".to_string(),
        audit_sink_to_db: false,
    };
    ReadOnlyBlockDevice::open(path.to_string_lossy().as_ref(), &opts)
        .expect("abrir el caso de fuzzing en solo lectura")
}

/// Ejecuta el pipeline real de parseo sobre una imagen y devuelve cuántas
/// particiones se detectaron. Los errores se consideran resultados válidos;
/// un pánico hace fallar el test.
fn exercise_image(path: &Path) -> usize {
    let mut device = open_device(path);
    let parsed = match partitions::parse_partitions(&mut device) {
        Ok(parsed) => parsed,
        Err(_) => return 0,
    };

    for partition in &parsed.partitions {
        // Sonda directa: cubre también particiones cuyo tipo no tiene parser.
        let _ = partitions::probe_filesystem_signature(&mut device, partition.start_lba);
        match partition.filesystem_type {
            FilesystemType::Ntfs => {
                let _ = ntfs::parse_ntfs_partition(&mut device, partition, false);
            }
            FilesystemType::Fat32 => {
                let _ = fat::parse_fat32_partition(&mut device, partition, false);
            }
            FilesystemType::Exfat => {
                let _ = fat::parse_exfat_partition(&mut device, partition, false);
            }
            _ => {}
        }
    }

    parsed.partitions.len()
}

/// Ejecuta además el escaneo profundo (particiones perdidas + $MFT huérfanos)
/// sobre una imagen. Devuelve cuántos candidatos de partición aparecieron.
fn exercise_deep_scan(path: &Path) -> usize {
    let mut device = open_device(path);
    let mut existing = match partitions::parse_partitions(&mut device) {
        Ok(parsed) => parsed.partitions,
        Err(_) => Vec::new(),
    };

    let candidates = match deep::scan_lost_partitions_with_recovery(&mut device, &existing) {
        Ok((candidates, recovered)) => {
            existing.extend(recovered);
            candidates
        }
        Err(_) => return 0,
    };

    let _ = deep::scan_raw_mft_orphans(&mut device, &existing, &[]);
    candidates.len()
}

/// Ejecuta el carving de firmas (Nivel 4) sobre una imagen escribiendo los
/// artefactos en `out_dir`. Devuelve cuántos artefactos se reconocieron.
fn exercise_carving(path: &Path, out_dir: &Path) -> usize {
    let size = std::fs::metadata(path)
        .expect("metadata del caso de carving")
        .len();
    let device = DiskDevice {
        id: None,
        device_id: "fuzz-carve".to_string(),
        display_name: "fuzz-carve".to_string(),
        model: "fuzz".to_string(),
        serial_number: "fuzz".to_string(),
        interface_type: DeviceInterfaceType::RawImage,
        capacity_bytes: size,
        sector_size: 512,
        total_sectors: size / 512,
        source_path: path.to_string_lossy().to_string(),
        is_sample_lab_image: true,
        is_read_only_verified: true,
        is_system_block_device: Some(false),
        mount_point: None,
        read_only_access_note: None,
        source_sha256: None,
        description: "caso de fuzzing de carving".to_string(),
    };
    let no_progress = |_: crate::contract::EngineProgressEvent| {};
    match crate::imaging::carve_unallocated_space_operation(
        "fuzz-carve",
        &device,
        None,
        Some(false),
        Some(out_dir.to_string_lossy().as_ref()),
        None,
        &no_progress,
    ) {
        Ok(result) => result.carved_files.len(),
        Err(_) => 0,
    }
}

/// Muta una copia del corpus con operaciones acotadas.
fn mutate(base: &[u8], rng: &mut Rng) -> Vec<u8> {
    let mut buf = base.to_vec();
    let len = buf.len();
    if len < 512 {
        return buf;
    }

    // Sesga la mayoría de mutaciones hacia la zona con estructuras (primeros
    // 2 MiB): MBR/GPT, VBR de la partición, $MFT/FAT y directorios.
    let structural_window = len.min(2 * 1024 * 1024);
    let ops = 1 + rng.range(10);

    for _ in 0..ops {
        let pos = if rng.range(100) < 70 {
            rng.range(structural_window)
        } else {
            rng.range(len)
        };

        match rng.range(5) {
            // Voltear bits.
            0 => buf[pos] ^= (rng.next_u64() as u8) | 1,
            // Byte aleatorio.
            1 => buf[pos] = rng.next_u64() as u8,
            // Copiar un tramo (provoca ciclos y punteros repetidos).
            2 => {
                let max_len = (len - pos).min(64);
                let n = 1 + rng.range(max_len);
                let src = rng.range(len - n);
                buf.copy_within(src..src + n, pos);
            }
            // Rellenar un tramo con un patrón.
            3 => {
                let max_len = (len - pos).min(4096);
                let n = 1 + rng.range(max_len);
                let patterns = [0x00u8, 0xff, 0x55, 0xaa];
                let value = patterns[rng.range(patterns.len())];
                for byte in &mut buf[pos..pos + n] {
                    *byte = value;
                }
            }
            // Escribir un entero little-endian (campos de geometría).
            _ => {
                let max_len = (len - pos).min(8);
                let n = 1 + rng.range(max_len);
                let value = rng.next_u64().to_le_bytes();
                buf[pos..pos + n].copy_from_slice(&value[..n]);
            }
        }
    }

    buf
}

fn seed_for(sample: usize, case: usize) -> u64 {
    // Constante dorada para decorrelacionar semillas.
    0x9E37_79B9_7F4A_7C15
        ^ ((sample as u64) << 32)
        ^ (case as u64).wrapping_mul(0xD1B5_4A32_D192_ED03)
}

#[test]
fn mutated_lab_corpus_does_not_panic() {
    let dir = temp_dir("lab");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("crear directorio de fuzzing");

    let samples = ensure_lab_sample_images(&dir);
    assert_eq!(samples.len(), LAB_SAMPLES.len());

    let case_path = dir.join("case.img");

    // Sanidad: la imagen sin mutar debe llegar a los parsers.
    let first = std::fs::read(dir.join(LAB_SAMPLES[0].filename)).expect("imagen base");
    std::fs::write(&case_path, &first).expect("escribir caso base");
    assert!(
        exercise_image(&case_path) >= 1,
        "la imagen LAB base debe detectar al menos una partición"
    );

    let mut cases = 0usize;
    for (sample_idx, sample) in LAB_SAMPLES.iter().enumerate() {
        let base = std::fs::read(dir.join(sample.filename)).expect("imagen base");
        for case_idx in 0..MUTATIONS_PER_SAMPLE {
            let mut rng = Rng::new(seed_for(sample_idx, case_idx));
            let mutated = mutate(&base, &mut rng);
            std::fs::write(&case_path, &mutated).expect("escribir caso mutado");
            let _ = exercise_image(&case_path);
            cases += 1;
        }
    }

    assert_eq!(cases, LAB_SAMPLES.len() * MUTATIONS_PER_SAMPLE);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn random_and_hostile_images_do_not_panic() {
    let dir = temp_dir("random");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("crear directorio de fuzzing");
    let case_path = dir.join("case.img");

    let mut rng = Rng::new(0xD1CE_5EED_1234_5678);
    for i in 0..RANDOM_CASES {
        let len = match rng.range(4) {
            0 => 512,
            1 => 4096,
            2 => 64 * 1024,
            _ => 256 * 1024,
        };
        let mut buf = vec![0u8; len];
        for byte in &mut buf {
            *byte = rng.next_u64() as u8;
        }

        // Un tercio de los casos lleva una MBR plausible para forzar el
        // recorrido de particiones y de los parsers de sistema de archivos.
        if i % 3 == 0 {
            buf[510] = 0x55;
            buf[511] = 0xaa;
            let total_sectors = (len / 512) as u64;
            for entry in 0..4usize {
                let off = 446 + entry * 16;
                buf[off + 4] = [0x07u8, 0x0c, 0x05, 0x83][rng.range(4)];
                let start = rng.range(total_sectors.max(1) as usize) as u32;
                let count = (rng.range(512) + 1) as u32;
                buf[off + 8..off + 12].copy_from_slice(&start.to_le_bytes());
                buf[off + 12..off + 16].copy_from_slice(&count.to_le_bytes());
            }
        }

        std::fs::write(&case_path, &buf).expect("escribir caso aleatorio");
        let _ = exercise_image(&case_path);
    }

    for (index, buf) in hostile_cases().into_iter().enumerate() {
        assert!(
            buf.len() >= 512,
            "el caso hostil #{index} debe tener al menos un sector"
        );
        std::fs::write(&case_path, &buf).expect("escribir caso hostil");
        let _ = exercise_image(&case_path);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// El escaneo profundo (particiones perdidas + registros $MFT huérfanos) procesa
/// bytes de disco sin estructura de confianza; esta campaña busca pánicos en
/// sus cortes de buffer y aritmética.
#[test]
fn deep_scan_does_not_panic() {
    let dir = temp_dir("deep");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("crear directorio de fuzzing");
    let samples = ensure_lab_sample_images(&dir);
    assert_eq!(samples.len(), LAB_SAMPLES.len());

    let case_path = dir.join("case.img");
    let mut cases = 0usize;

    // Mutaciones del corpus real (menos que la campaña base: el escaneo
    // profundo recorre hasta 16 MiB por caso).
    for (sample_idx, sample) in LAB_SAMPLES.iter().enumerate() {
        let base = std::fs::read(dir.join(sample.filename)).expect("imagen base");
        for case_idx in 0..12 {
            let mut rng = Rng::new(seed_for(0xD00D + sample_idx, case_idx));
            let mutated = mutate(&base, &mut rng);
            std::fs::write(&case_path, &mutated).expect("escribir caso mutado");
            let _ = exercise_deep_scan(&case_path);
            cases += 1;
        }
    }

    // Imágenes llenas de registros FILE con campos pseudoaleatorios pero fixup
    // válido, para entrar en el parser de atributos de $MFT.
    let deep_cases = deep_hostile_records();
    for buf in &deep_cases {
        std::fs::write(&case_path, buf).expect("escribir caso profundo");
        let _ = exercise_deep_scan(&case_path);
        cases += 1;
    }

    assert_eq!(cases, LAB_SAMPLES.len() * 12 + deep_cases.len());
    let _ = std::fs::remove_dir_all(&dir);
}

/// El carving de firmas recorre toda la imagen (en ventanas solapadas de 16 MiB)
/// y calcula longitudes a partir de cabeceras no confiables
/// (PE/ELF/ZIP/SQLite/RIFF). Esta campaña busca pánicos por desbordamiento o
/// cortes de buffer.
#[test]
fn carving_does_not_panic() {
    let dir = temp_dir("carve");
    let out_dir = temp_dir("carve-out");
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&out_dir);
    std::fs::create_dir_all(&dir).expect("crear directorio de carving");
    std::fs::create_dir_all(&out_dir).expect("crear salida de carving");
    let samples = ensure_lab_sample_images(&dir);
    assert_eq!(samples.len(), LAB_SAMPLES.len());

    let case_path = dir.join("case.img");
    let mut cases = 0usize;

    // Las muestras LAB son de 8 MiB: una sola ventana de escaneo.
    for (sample_idx, sample) in LAB_SAMPLES.iter().enumerate() {
        let base = std::fs::read(dir.join(sample.filename)).expect("imagen base");
        for case_idx in 0..4 {
            let mut rng = Rng::new(seed_for(0xCA5E + sample_idx, case_idx));
            let mutated = mutate(&base, &mut rng);
            std::fs::write(&case_path, &mutated).expect("escribir caso mutado");
            let _ = exercise_carving(&case_path, &out_dir);
            cases += 1;
        }
    }

    let carve_cases = carve_hostile_cases();
    for buf in &carve_cases {
        std::fs::write(&case_path, buf).expect("escribir caso de carving");
        let _ = exercise_carving(&case_path, &out_dir);
        cases += 1;
    }

    assert_eq!(cases, LAB_SAMPLES.len() * 4 + carve_cases.len());
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&out_dir);
}

/// Cabeceras de firma con longitudes/offsets en el límite. Varias rutas suman
/// campos del disco en `usize`/`u64`; con aritmética no saturante, un valor
/// máximo desborda en debug.
fn carve_hostile_cases() -> Vec<Vec<u8>> {
    let mut cases: Vec<Vec<u8>> = Vec::new();

    // 1) ELF64 con `shoff = u64::MAX` y tabla de secciones declarada. Sin
    //    saturación, `shoff + shentsize * shnum` desborda.
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..4].copy_from_slice(b"\x7fELF");
        img[4] = 2; // ELF64
        img[40..48].copy_from_slice(&u64::MAX.to_le_bytes()); // shoff
        img[58..60].copy_from_slice(&1u16.to_le_bytes()); // shentsize
        img[60..62].copy_from_slice(&1u16.to_le_bytes()); // shnum
        cases.push(img);
    }

    // 2) ELF64 con `shentsize * shnum` máximo y shoff alto.
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..4].copy_from_slice(b"\x7fELF");
        img[4] = 2;
        img[40..48].copy_from_slice(&(u64::MAX - 1).to_le_bytes());
        img[58..60].copy_from_slice(&u16::MAX.to_le_bytes());
        img[60..62].copy_from_slice(&u16::MAX.to_le_bytes());
        cases.push(img);
    }

    // 3) ZIP con EOCD al final y comentario máximo; SQLite con página de
    //    64 KiB y recuento máximo; PE con offsets de sección máximos.
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..4].copy_from_slice(b"PK\x03\x04");
        let eocd = img.len() - 22;
        img[eocd..eocd + 4].copy_from_slice(b"PK\x05\x06");
        img[eocd + 20..eocd + 22].copy_from_slice(&u16::MAX.to_le_bytes());
        cases.push(img);
    }
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..16].copy_from_slice(b"SQLite format 3\0");
        img[16..18].copy_from_slice(&1u16.to_be_bytes()); // 65536 bytes/página
        img[28..32].copy_from_slice(&u32::MAX.to_be_bytes()); // páginas
        cases.push(img);
    }
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..2].copy_from_slice(b"MZ");
        img[60..64].copy_from_slice(&64u32.to_le_bytes()); // PE en offset 64
        let pe = 64;
        img[pe..pe + 4].copy_from_slice(b"PE\0\0");
        img[pe + 6..pe + 8].copy_from_slice(&16u16.to_le_bytes()); // secciones
        img[pe + 20..pe + 22].copy_from_slice(&u16::MAX.to_le_bytes()); // opt size
        cases.push(img);
    }

    // 4) Firmas con pie de página al borde: PNG/PDF/RIFF/MP3.
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..8].copy_from_slice(b"\x89PNG\r\n\x1a\n");
        let png_end = img.len();
        img[png_end - 12..].copy_from_slice(b"\0\0\0\0IEND\xaeB`\x82");
        cases.push(img);
    }
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..5].copy_from_slice(b"%PDF-");
        let footer = img.len() - 6;
        img[footer..footer + 5].copy_from_slice(b"%%EOF");
        if let Some(last) = img.last_mut() {
            *last = b'\n';
        }
        cases.push(img);
    }
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..4].copy_from_slice(b"RIFF");
        img[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        img[8..12].copy_from_slice(b"WAVE");
        cases.push(img);
    }
    {
        let mut img = vec![0u8; 64 * 1024];
        img[..3].copy_from_slice(b"ID3");
        img[3] = 4;
        img[6..10].copy_from_slice(&[0x7f, 0x7f, 0x7f, 0x7f]);
        cases.push(img);
    }

    cases
}

/// Casos diseñados para llevar los campos de geometría al límite.
fn hostile_cases() -> Vec<Vec<u8>> {
    let mut cases: Vec<Vec<u8>> = Vec::new();

    // 1) NTFS superfloppy con $MFT y geometría extremos. `raw_clusters_per_mft_record`
    //    negativo (-10) es válido (1024 bytes); el LCN de $MFT es u64::MAX.
    {
        let mut img = vec![0u8; 64 * 1024];
        img[3..11].copy_from_slice(b"NTFS    ");
        img[11..13].copy_from_slice(&4096u16.to_le_bytes());
        img[13] = 128;
        img[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        img[48..56].copy_from_slice(&u64::MAX.to_le_bytes());
        img[64] = 0xf6; // -10 => 1 << 10 = 1024 bytes por registro MFT
        img[510] = 0x55;
        img[511] = 0xaa;
        cases.push(img);
    }

    // 2) exFAT en una partición MBR que declara ~2 TiB de tamaño, con clúster
    //    de 2^25 sectores y una cadena FAT que salta a un clúster casi EOC.
    //    Sin saturación, `(cluster - 2) * bytes_per_cluster` desborda u64.
    {
        let mut img = vec![0u8; 64 * 1024];
        // MBR: partición exFAT/NTFS que se cree enorme.
        img[446 + 4] = 0x07;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        // VBR exFAT en LBA 1.
        let vbr = 512;
        img[vbr + 3..vbr + 11].copy_from_slice(b"EXFAT   ");
        img[vbr + 80..vbr + 84].copy_from_slice(&1u32.to_le_bytes()); // FAT en sector 1
        img[vbr + 84..vbr + 88].copy_from_slice(&1u32.to_le_bytes()); // 1 sector de FAT
        img[vbr + 88..vbr + 92].copy_from_slice(&16u32.to_le_bytes()); // heap en sector 16
        img[vbr + 92..vbr + 96].copy_from_slice(&u32::MAX.to_le_bytes()); // cluster_count
        img[vbr + 96..vbr + 100].copy_from_slice(&2u32.to_le_bytes()); // raíz en clúster 2
        img[vbr + 108] = 12; // 4096 bytes/sector
        img[vbr + 109] = 25; // 2^25 sectores/clúster
                             // FAT[2] = 0xFFFF_FFF0: por debajo de EOC pero absurdo.
        let fat_entry_2 = vbr + 4096 + 2 * 4;
        img[fat_entry_2..fat_entry_2 + 4].copy_from_slice(&0xffff_fff0u32.to_le_bytes());
        cases.push(img);
    }

    // 3) GPT con tabla de entradas en un LBA fuera de límites.
    {
        let mut img = vec![0u8; 512 * 1024];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&1u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let h = 512;
        img[h..h + 8].copy_from_slice(b"EFI PART");
        img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
        img[h + 72..h + 80].copy_from_slice(&u64::MAX.to_le_bytes());
        img[h + 80..h + 84].copy_from_slice(&u32::MAX.to_le_bytes());
        img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        cases.push(img);
    }

    // 4) GPT con tabla en límites pero con entradas que apuntan fuera del
    //    dispositivo y rangos LBA invertidos.
    {
        let mut img = vec![0u8; 512 * 1024];
        img[446 + 4] = 0xee;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&1u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let h = 512;
        img[h..h + 8].copy_from_slice(b"EFI PART");
        img[h + 12..h + 16].copy_from_slice(&92u32.to_le_bytes());
        img[h + 72..h + 80].copy_from_slice(&2u64.to_le_bytes());
        img[h + 80..h + 84].copy_from_slice(&128u32.to_le_bytes());
        img[h + 84..h + 88].copy_from_slice(&128u32.to_le_bytes());
        for entry in 0..8usize {
            let off = 2 * 512 + entry * 128;
            for (i, byte) in img[off..off + 16].iter_mut().enumerate() {
                *byte = (entry * 16 + i + 1) as u8;
            }
            let first = if entry % 2 == 0 { 0u64 } else { u64::MAX };
            let last = if entry % 2 == 0 { u64::MAX } else { 0u64 };
            img[off + 32..off + 40].copy_from_slice(&first.to_le_bytes());
            img[off + 40..off + 48].copy_from_slice(&last.to_le_bytes());
        }
        cases.push(img);
    }

    // 5) EBR que se apunta a sí mismo (ciclo inmediato).
    {
        let mut img = vec![0u8; 64 * 1024];
        img[446 + 4] = 0x05;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&1u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let ebr = 512;
        img[ebr + 446 + 4] = 0x05;
        img[ebr + 446 + 8..ebr + 446 + 12].copy_from_slice(&0u32.to_le_bytes());
        img[ebr + 446 + 12..ebr + 446 + 16].copy_from_slice(&1u32.to_le_bytes());
        img[ebr + 510] = 0x55;
        img[ebr + 511] = 0xaa;
        cases.push(img);
    }

    // 6) Cadena EBR 1 -> 2 -> 1 (ciclo no inmediato).
    {
        let mut img = vec![0u8; 64 * 1024];
        img[446 + 4] = 0x0f;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&1u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        for (lba, next_rel) in [(1u64, 1u32), (2u64, u32::MAX)] {
            let base = (lba * 512) as usize;
            img[base + 446 + 4] = 0x0f;
            img[base + 446 + 8..base + 446 + 12].copy_from_slice(&next_rel.to_le_bytes());
            img[base + 446 + 12..base + 446 + 16].copy_from_slice(&1u32.to_le_bytes());
            img[base + 510] = 0x55;
            img[base + 511] = 0xaa;
        }
        cases.push(img);
    }

    // 7) FAT32 con geometría absurda (sectores por FAT y clúster máximos).
    {
        let mut img = vec![0u8; 128 * 1024];
        img[446 + 4] = 0x0c;
        img[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
        img[446 + 12..446 + 16].copy_from_slice(&200u32.to_le_bytes());
        img[510] = 0x55;
        img[511] = 0xaa;
        let vbr = 512;
        img[vbr + 11..vbr + 13].copy_from_slice(&4096u16.to_le_bytes());
        img[vbr + 13] = 255;
        img[vbr + 14..vbr + 16].copy_from_slice(&u16::MAX.to_le_bytes());
        img[vbr + 16] = 255;
        img[vbr + 36..vbr + 40].copy_from_slice(&u32::MAX.to_le_bytes());
        img[vbr + 44..vbr + 48].copy_from_slice(&2u32.to_le_bytes());
        img[vbr + 82..vbr + 90].copy_from_slice(b"FAT32   ");
        cases.push(img);
    }

    cases
}

/// Construye imágenes con cientos de registros `FILE` de 1024 bytes. El fixup
/// USA es válido (para que el parser no los descarte) y los atributos contienen
/// valores pseudoaleatorios y extremos: offsets de contenido enormes, atributos
/// no residentes con run lists absurdas, nombres de longitud máxima, etc.
fn deep_hostile_records() -> Vec<Vec<u8>> {
    const RECORD: usize = 1024;
    const RECORDS: usize = 128;
    let mut cases: Vec<Vec<u8>> = Vec::new();

    let mut img = vec![0u8; RECORD * RECORDS];
    let mut rng = Rng::new(0x5EED_0F4D_3312_7799);

    for rec in 0..RECORDS {
        let base = rec * RECORD;
        for byte in &mut img[base..base + RECORD] {
            *byte = rng.next_u64() as u8;
        }
        img[base..base + 4].copy_from_slice(b"FILE");

        // USA válido: 2 sectores de 512 B dentro del registro de 1024 B.
        let usa_offset = 48usize;
        let usa_count = 3u16;
        img[base + 4..base + 6].copy_from_slice(&(usa_offset as u16).to_le_bytes());
        img[base + 6..base + 8].copy_from_slice(&usa_count.to_le_bytes());
        let usn = 0x1234u16;
        img[base + usa_offset..base + usa_offset + 2].copy_from_slice(&usn.to_le_bytes());
        for sector in 0..(usa_count as usize - 1) {
            let end = base + (sector + 1) * 512 - 2;
            img[end..end + 2].copy_from_slice(&usn.to_le_bytes());
            let replacement = rng.next_u64() as u16;
            let pos = base + usa_offset + 2 + sector * 2;
            img[pos..pos + 2].copy_from_slice(&replacement.to_le_bytes());
        }

        // record_number >= 12 para que no se descarte como metadato.
        let rec_no = 12u32 + rec as u32;
        img[base + 44..base + 48].copy_from_slice(&rec_no.to_le_bytes());
        img[base + 22..base + 24].copy_from_slice(&(rng.next_u64() as u16).to_le_bytes());

        // Deja al menos 66+16 bytes de registro para la zona de nombre.
        let attr_off = 42 + rng.range(900);
        img[base + 20..base + 22].copy_from_slice(&(attr_off as u16).to_le_bytes());

        let a = base + attr_off;
        let max_len = RECORD - attr_off;
        let attr_type = [0x30u32, 0x80, 0x10, 0x1234, 0xFFFF_FFFE][rng.range(5)];
        img[a..a + 4].copy_from_slice(&attr_type.to_le_bytes());
        let attr_len = match rng.range(6) {
            0 => 0u32,
            1 => u32::MAX,
            2 => (max_len as u32).saturating_add(1),
            3 => 8,
            4 => max_len as u32,
            _ => 16 + rng.range(max_len.saturating_sub(16)) as u32,
        };
        img[a + 4..a + 8].copy_from_slice(&attr_len.to_le_bytes());
        img[a + 8] = (rng.next_u64() & 1) as u8;
        img[a + 9] = (rng.next_u64() % 8) as u8;
        img[a + 20..a + 22].copy_from_slice(&(rng.next_u64() as u16).to_le_bytes());
        img[a + 32..a + 34].copy_from_slice(&(rng.next_u64() as u16).to_le_bytes());
        let chars = rng.range(16) as u16;
        img[a + 64..a + 66].copy_from_slice(&chars.to_le_bytes());
        for i in 0..8 {
            let pos = a + 66 + i * 2;
            if pos + 2 <= base + RECORD {
                img[pos] = b'A' + (rng.range(26) as u8);
                img[pos + 1] = 0;
            }
        }
    }
    cases.push(img);

    // Dos registros extremos: uno con nombre válido y otro con offsets fuera
    // de rango (los guards deben cortar antes de cortar el buffer).
    let mut extremes = vec![0u8; RECORD * 2];
    for rec in 0..2usize {
        let base = rec * RECORD;
        extremes[base..base + 4].copy_from_slice(b"FILE");
        extremes[base + 4..base + 6].copy_from_slice(&48u16.to_le_bytes());
        extremes[base + 6..base + 8].copy_from_slice(&3u16.to_le_bytes());
        extremes[base + 48..base + 50].copy_from_slice(&0x1234u16.to_le_bytes());
        extremes[base + 510..base + 512].copy_from_slice(&0x1234u16.to_le_bytes());
        extremes[base + 1022..base + 1024].copy_from_slice(&0x1234u16.to_le_bytes());
        extremes[base + 20..base + 22].copy_from_slice(&56u16.to_le_bytes());
        extremes[base + 22..base + 24].copy_from_slice(&1u16.to_le_bytes());
        extremes[base + 44..base + 48].copy_from_slice(&(100 + rec as u32).to_le_bytes());

        let a = base + 56;
        extremes[a..a + 4].copy_from_slice(&0x30u32.to_le_bytes());
        extremes[a + 4..a + 8].copy_from_slice(&968u32.to_le_bytes());
        extremes[a + 8] = 0;
        if rec == 0 {
            // $FILE_NAME dentro del atributo, nombre de 4 caracteres.
            extremes[a + 20..a + 22].copy_from_slice(&24u16.to_le_bytes());
            extremes[a + 64..a + 66].copy_from_slice(&4u16.to_le_bytes());
            for i in 0..4usize {
                let pos = a + 24 + 66 + i * 2;
                extremes[pos] = b'A' + i as u8;
                extremes[pos + 1] = 0;
            }
        } else {
            extremes[a + 20..a + 22].copy_from_slice(&u16::MAX.to_le_bytes());
            extremes[a + 64..a + 66].copy_from_slice(&255u16.to_le_bytes());
        }
    }
    cases.push(extremes);

    cases
}
