//! Puerto 1:1 de server/engine/forensicTools.ts — clasificación de archivos por
//! categoría, detección de firmas por cabecera, metadatos forenses, búsqueda
//! cruda en disco y entropía de Shannon por segmentos.

use crate::contract::{
    AuditStatus, DiskEntropySegment, EntropyClassification, FileCategory, RawSearchMatch,
    RecoveredFileEntry, RecoveryConfidence, SearchEncoding,
};
use crate::error::EngineResult;
use crate::read_only::ReadOnlyBlockDevice;
use crate::util::base64_decode;

/// Ventana máxima de lectura para búsqueda cruda / entropía (16 MiB, igual que el TS).
const RAW_SEARCH_SCAN_BYTES: u64 = 16 * 1024 * 1024;
/// Máximo de coincidencias del TS para searchRawDisk.
const RAW_SEARCH_MAX_MATCHES: u64 = 200;

/// Puerto 1:1 de `classifyFileCategory(fileName, isDirectory)`.
pub fn classify_file_category(file_name: &str, is_directory: bool) -> FileCategory {
    if is_directory {
        return FileCategory::OTRO;
    }
    let ext = std::path::Path::new(file_name)
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
        .unwrap_or_default();
    match ext.as_str() {
        ".pdf" | ".doc" | ".docx" | ".xls" | ".xlsx" | ".ppt" | ".pptx" | ".txt" | ".csv"
        | ".md" | ".rtf" | ".odt" => FileCategory::DOCUMENTO,
        ".png" | ".jpg" | ".jpeg" | ".gif" | ".bmp" | ".webp" | ".tiff" | ".svg" | ".raw"
        | ".heic" | ".heif" | ".avif" => FileCategory::IMAGEN,
        ".mp4" | ".mov" | ".avi" | ".mkv" | ".mp3" | ".wav" | ".flac" | ".aac" | ".m4a" => {
            FileCategory::AUDIO_VIDEO
        }
        ".zip" | ".rar" | ".7z" | ".tar" | ".gz" | ".bz2" | ".xz" => FileCategory::COMPRIMIDO,
        ".db" | ".sqlite" | ".sqlite3" | ".mdb" | ".accdb" | ".sql" | ".json" | ".xml" => {
            FileCategory::BASE_DATOS
        }
        ".exe" | ".dll" | ".sys" | ".elf" | ".bin" | ".msi" | ".bat" | ".sh" | ".log" => {
            FileCategory::SISTEMA
        }
        _ => FileCategory::OTRO,
    }
}

/// Puerto 1:1 de `detectHeaderSignatureLabel(header)`.
pub fn detect_header_signature_label(header: &[u8]) -> Option<String> {
    if header.len() < 4 {
        return None;
    }
    if header.len() >= 8 && header[0..8] == [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] {
        return Some("PNG".to_string());
    }
    if header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF {
        return Some("JPEG".to_string());
    }
    if &header[0..4] == b"%PDF" {
        return Some("PDF".to_string());
    }
    if header.len() >= 6 && (&header[0..6] == b"GIF87a" || &header[0..6] == b"GIF89a") {
        return Some("GIF".to_string());
    }
    if header[0..4] == [0x50, 0x4b, 0x03, 0x04] {
        return Some("ZIP/Office".to_string());
    }
    if header.len() >= 16 && &header[0..16] == b"SQLite format 3\x00" {
        return Some("SQLITE".to_string());
    }
    if header[0] == 0x4d && header[1] == 0x5a {
        return Some("EXE/DLL (MZ)".to_string());
    }
    if header[0..4] == [0x7f, 0x45, 0x4c, 0x46] {
        return Some("ELF".to_string());
    }
    if header.len() >= 12 && &header[0..4] == b"RIFF" {
        if &header[8..12] == b"WAVE" {
            return Some("WAV".to_string());
        }
        if &header[8..12] == b"AVI " {
            return Some("AVI".to_string());
        }
    }
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        return Some(
            match &header[8..12] {
                b"avif" | b"avis" => "AVIF",
                b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"hevx" | b"hevm" | b"hevs"
                | b"mif1" | b"msf1" => "HEIC/HEIF",
                _ => "MP4/ISO BMFF",
            }
            .to_string(),
        );
    }
    None
}

/// Puerto 1:1 de `enrichFilesWithForensicMetadata(device, files)`:
/// asigna `category`, lee la cabecera real (residente o vía dataRuns) y marca
/// `detectedSignatureMismatch` con las mismas reglas que el TS.
pub fn enrich_files_with_forensic_metadata(
    device: &mut ReadOnlyBlockDevice,
    files: &mut [RecoveredFileEntry],
) {
    for f in files.iter_mut() {
        f.category = Some(classify_file_category(&f.name, f.is_directory));

        if f.is_directory || f.size_bytes < 8 {
            // El TS hace `{...f, category}`: conserva un mismatch previo.
            continue;
        }

        let header: Vec<u8> = if f.is_resident {
            f.resident_base64
                .as_deref()
                .map(base64_decode)
                .map(|v| v.into_iter().take(16).collect())
                .unwrap_or_default()
        } else if !f.data_runs.is_empty() && f.recovery_confidence != RecoveryConfidence::NULA {
            let len = std::cmp::min(16, f.size_bytes);
            device
                .read_bytes_labeled(f.data_runs[0].byte_offset, len, "CHECK_FILE_MAGIC", 1)
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let detected = detect_header_signature_label(&header);
        let ext = std::path::Path::new(&f.name)
            .extension()
            .map(|e| format!(".{}", e.to_string_lossy().to_ascii_lowercase()))
            .unwrap_or_default();

        f.detected_signature_mismatch = match detected.as_deref() {
            Some("EXE/DLL (MZ)")
                if !matches!(ext.as_str(), ".exe" | ".dll" | ".sys" | ".msi" | ".com") =>
            {
                Some(format!(
                    "Discrepancia crítica: extensión \"{ext}\" pero cabecera ejecutable MZ/PE."
                ))
            }
            Some("PDF") if !ext.is_empty() && ext != ".pdf" => Some(format!(
                "Discrepancia de tipo: extensión \"{ext}\" pero firma interna %PDF."
            )),
            Some("PNG") if !ext.is_empty() && ext != ".png" => {
                Some(format!("Extensión \"{ext}\" no coincide con cabecera PNG."))
            }
            Some("JPEG") if !ext.is_empty() && ext != ".jpg" && ext != ".jpeg" => Some(format!(
                "Extensión \"{ext}\" no coincide con cabecera JPEG."
            )),
            Some("HEIC/HEIF") if !ext.is_empty() && ext != ".heic" && ext != ".heif" => Some(
                format!("Extensión \"{ext}\" no coincide con contenedor HEIC/HEIF."),
            ),
            Some("AVIF") if !ext.is_empty() && ext != ".avif" => Some(format!(
                "Extensión \"{ext}\" no coincide con contenedor AVIF."
            )),
            _ => None,
        };
    }
}

/// Puerto 1:1 de `searchRawDiskOperation`: búsqueda cruda sobre los primeros
/// 16 MiB del dispositivo en ASCII, UTF-16LE o HEX (máx. 200 coincidencias).
pub fn search_raw_disk_operation(
    device: &mut ReadOnlyBlockDevice,
    pattern: &str,
    encoding: SearchEncoding,
    max_matches: u64,
) -> EngineResult<(Vec<RawSearchMatch>, u64)> {
    let trimmed = pattern.trim();
    if trimmed.is_empty() {
        return Ok((Vec::new(), 0));
    }

    let needle: Vec<u8> = match encoding {
        SearchEncoding::Hex => {
            let clean: String = trimmed.chars().filter(|c| c.is_ascii_hexdigit()).collect();
            if clean.len() < 2 || clean.len() % 2 != 0 {
                return Ok((Vec::new(), 0));
            }
            match hex::decode(clean.as_bytes()) {
                Ok(v) => v,
                Err(_) => return Ok((Vec::new(), 0)),
            }
        }
        SearchEncoding::Utf16Le => trimmed
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect::<Vec<u8>>(),
        SearchEncoding::Ascii => trimmed.as_bytes().to_vec(),
    };
    if needle.is_empty() {
        return Ok((Vec::new(), 0));
    }

    // TS: `Math.min(200, Math.max(1, options.maxMatches ?? 50))`. Un 0
    // explícito se convierte en 1 (no en el valor por defecto).
    let max_matches = max_matches.clamp(1, RAW_SEARCH_MAX_MATCHES);

    let sector_size = device.sector_size.max(1);
    let scan_bytes = std::cmp::min(device.size_bytes, RAW_SEARCH_SCAN_BYTES);
    let buf = device.read_bytes_labeled(0, scan_bytes, "RAW_BINARY_SEARCH", 4)?;

    let mut matches: Vec<RawSearchMatch> = Vec::new();
    let mut pos = 0usize;
    while (matches.len() as u64) < max_matches && pos < buf.len() {
        let idx = match find_subslice(&buf[pos..], &needle) {
            Some(i) => pos + i,
            None => break,
        };
        let ctx_start = idx.saturating_sub(8);
        let ctx_end = std::cmp::min(buf.len(), idx + needle.len() + 24);
        let snippet = &buf[ctx_start..ctx_end];
        let snippet_ascii: String = snippet
            .iter()
            .map(|&b| {
                if (0x20..=0x7e).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        let hex_len = std::cmp::min(16, snippet.len());
        let snippet_hex = snippet[..hex_len]
            .iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(" ");

        matches.push(RawSearchMatch {
            match_index: matches.len() as u64 + 1,
            lba: idx as u64 / sector_size,
            byte_offset: idx as u64,
            encoding,
            snippet_ascii,
            snippet_hex,
        });
        pos = idx + std::cmp::max(1, needle.len());
    }

    let enc_label = match encoding {
        SearchEncoding::Ascii => "ASCII",
        SearchEncoding::Utf16Le => "UTF16LE",
        SearchEncoding::Hex => "HEX",
    };
    // `trimmed.slice(0, 32)` cuenta unidades UTF-16 (no chars).
    let preview: String = {
        let units: Vec<u16> = trimmed.encode_utf16().take(32).collect();
        String::from_utf16_lossy(&units)
    };
    device.record_audit(
        4,
        "SEARCH_RAW_DISK",
        0,
        scan_bytes,
        AuditStatus::Ok,
        &format!(
            "Búsqueda {} (\"{}\"): {} coincidencia(s) en {} bytes.",
            enc_label,
            preview,
            matches.len(),
            scan_bytes
        ),
    );

    Ok((matches, scan_bytes))
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Entropía de Shannon en bits/byte sobre un búfer.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0f64;
    for &c in counts.iter() {
        if c == 0 {
            continue;
        }
        let p = c as f64 / len;
        entropy -= p * p.log2();
    }
    entropy
}

/// Clasificación de un segmento por entropía / ratio de ceros.
/// Umbrales idénticos al TS (`forensicTools.ts`): ZERO_TRIM >= 0.995,
/// ENCRYPTED_COMPRESSED >= 7.35, LOW_STRUCTURED <= 5.5, resto BINARY_MEDIA.
fn classify_entropy_segment(entropy: f64, zero_ratio: f64) -> EntropyClassification {
    if zero_ratio >= 0.995 {
        EntropyClassification::ZeroTrim
    } else if entropy >= 7.35 {
        EntropyClassification::EncryptedCompressed
    } else if entropy <= 5.5 {
        EntropyClassification::LowStructured
    } else {
        EntropyClassification::BinaryMedia
    }
}

/// Puerto 1:1 de `computeDiskEntropyOperation`: entropía de Shannon sobre los
/// primeros 16 MiB divididos en `segmentCount` segmentos (16..96, por defecto 64).
pub fn compute_disk_entropy_operation(
    device: &mut ReadOnlyBlockDevice,
    segment_count: u64,
) -> EngineResult<(Vec<DiskEntropySegment>, f64)> {
    let sector_size = device.sector_size.max(1);
    let scan_bytes = std::cmp::min(device.size_bytes, RAW_SEARCH_SCAN_BYTES);
    let buf = device.read_bytes_labeled(0, scan_bytes, "COMPUTE_SHANNON_ENTROPY", 4)?;

    // `segment_count == 0` es el centinela de "no especificado" en este puerto
    // (la ruta TS usa `?? 64` antes de llamar al motor).
    let target_segs = if segment_count == 0 {
        64
    } else {
        segment_count
    }
    .clamp(16, 96);
    let total_sectors = std::cmp::max(1, buf.len() as u64 / sector_size);
    let actual_segs = std::cmp::min(target_segs, total_sectors);

    let mut segments: Vec<DiskEntropySegment> = Vec::new();
    let mut entropy_sum = 0.0f64;

    for i in 0..actual_segs {
        let start_lba = (i * total_sectors) / actual_segs;
        let end_lba = std::cmp::max(start_lba, ((i + 1) * total_sectors) / actual_segs - 1);
        let byte_start = start_lba * sector_size;
        let byte_end = std::cmp::min(buf.len() as u64, (end_lba + 1) * sector_size);
        if byte_end <= byte_start {
            continue;
        }
        let slice = &buf[byte_start as usize..byte_end as usize];
        let entropy = round3(shannon_entropy(slice));
        // El TS clasifica con el ratio SIN redondear y sólo redondea el campo
        // `zeroRatio` que se devuelve.
        let raw_zero_ratio = slice.iter().filter(|&&b| b == 0).count() as f64 / slice.len() as f64;
        let zero_ratio = round3(raw_zero_ratio);
        entropy_sum += entropy;
        let classification = classify_entropy_segment(entropy, raw_zero_ratio);

        segments.push(DiskEntropySegment {
            segment_index: i,
            start_lba,
            end_lba,
            shannon_entropy: entropy,
            zero_ratio,
            classification,
        });
    }

    let average_entropy = if segments.is_empty() {
        0.0
    } else {
        round3(entropy_sum / segments.len() as f64)
    };

    device.record_audit(
        4,
        "DISK_SHANNON_ENTROPY",
        0,
        buf.len() as u64,
        AuditStatus::Ok,
        &format!(
            "Mapa de entropía Shannon calculado en {} segmentos (media={} bits/byte).",
            segments.len(),
            average_entropy
        ),
    );

    Ok((segments, average_entropy))
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classify_file_category_matches_ts_rules() {
        assert_eq!(
            classify_file_category("Informe.PDF", false),
            FileCategory::DOCUMENTO
        );
        assert_eq!(
            classify_file_category("foto.JPEG", false),
            FileCategory::IMAGEN
        );
        assert_eq!(
            classify_file_category("clip.mp4", false),
            FileCategory::AUDIO_VIDEO
        );
        assert_eq!(
            classify_file_category("backup.7z", false),
            FileCategory::COMPRIMIDO
        );
        assert_eq!(
            classify_file_category("datos.sqlite3", false),
            FileCategory::BASE_DATOS
        );
        assert_eq!(
            classify_file_category("driver.sys", false),
            FileCategory::SISTEMA
        );
        assert_eq!(
            classify_file_category("sin_extension", false),
            FileCategory::OTRO
        );
        assert_eq!(
            classify_file_category("carpeta.pdf", true),
            FileCategory::OTRO
        );
    }

    #[test]
    fn detect_header_signature_label_matches_ts_rules() {
        assert_eq!(
            detect_header_signature_label(&[0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
            Some("PNG".to_string())
        );
        assert_eq!(
            detect_header_signature_label(&[0xFF, 0xD8, 0xFF, 0xE0]),
            Some("JPEG".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"%PDF-1.7"),
            Some("PDF".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"GIF89a...."),
            Some("GIF".to_string())
        );
        assert_eq!(
            detect_header_signature_label(&[0x50, 0x4b, 0x03, 0x04]),
            Some("ZIP/Office".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"SQLite format 3\x00"),
            Some("SQLITE".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"MZ\x90\x00"),
            Some("EXE/DLL (MZ)".to_string())
        );
        assert_eq!(
            detect_header_signature_label(&[0x7f, b'E', b'L', b'F']),
            Some("ELF".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"RIFF\x00\x00\x00\x00WAVEfmt "),
            Some("WAV".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"RIFF\x00\x00\x00\x00AVI LIST"),
            Some("AVI".to_string())
        );
        assert_eq!(detect_header_signature_label(b"abc"), None);
        assert_eq!(detect_header_signature_label(b"????"), None);
    }

    #[test]
    fn detect_header_signature_label_recognizes_iso_bmff_brands() {
        assert_eq!(
            detect_header_signature_label(b"\x00\x00\x00\x18ftypheic\x00\x00\x00\x00mif1"),
            Some("HEIC/HEIF".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"\x00\x00\x00\x14ftypavif\x00\x00\x00\x00avif"),
            Some("AVIF".to_string())
        );
        assert_eq!(
            detect_header_signature_label(b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00isom"),
            Some("MP4/ISO BMFF".to_string())
        );
    }

    #[test]
    fn shannon_entropy_matches_known_values() {
        assert_eq!(shannon_entropy(&[]), 0.0);
        assert_eq!(shannon_entropy(&[0u8; 1024]), 0.0);

        // Dos símbolos equiprobables => exactamente 1 bit/byte.
        let alternos: Vec<u8> = (0..1024)
            .map(|i| if i % 2 == 0 { 0u8 } else { 255u8 })
            .collect();
        assert!((shannon_entropy(&alternos) - 1.0).abs() < 1e-9);

        // Byte uniforme sobre 0..=255 => 8 bits/byte.
        let uniforme: Vec<u8> = (0..=255u8).collect();
        assert!((shannon_entropy(&uniforme) - 8.0).abs() < 1e-9);
    }

    #[test]
    fn classify_entropy_segment_uses_ts_thresholds() {
        assert_eq!(
            classify_entropy_segment(0.0, 0.995),
            EntropyClassification::ZeroTrim
        );
        assert_eq!(
            classify_entropy_segment(7.9, 0.1),
            EntropyClassification::EncryptedCompressed
        );
        assert_eq!(
            classify_entropy_segment(4.0, 0.2),
            EntropyClassification::LowStructured
        );
        assert_eq!(
            classify_entropy_segment(6.5, 0.2),
            EntropyClassification::BinaryMedia
        );
    }

    #[test]
    fn round3_matches_ts_to_fixed_3() {
        assert_eq!(round3(1.23456), 1.235);
        assert_eq!(round3(0.0), 0.0);
        assert_eq!(round3(7.9999), 8.0);
    }
}
