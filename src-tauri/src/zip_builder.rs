//! Puerto de server/engine/zipBuilder.ts usando crate zip 2.
//!
//! NOTA: el TS hace un builder manual STORE (method 0) binario. La tarea manda
//! usar `zip::write::ZipWriter` + `SimpleFileOptions` con Deflated; los nombres
//! de entradas (ya saneados como en el TS: sin '/' inicial, '..'→'_') y la
//! ausencia de fecha se conservan (el default del crate es 1980-01-01, el TS
//! escribe ceros en date/time: única diferencia.DateField).

use std::io::{Seek, Write};

use crate::error::{EngineError, EngineResult};

/// Entry de entrada, igual que el TS: { name, data }.
#[cfg(test)]
#[derive(Debug, Clone)]
pub struct ZipInputEntry {
    pub name: String,
    pub data: Vec<u8>,
}

/// Saneado de nombre seguro para entradas ZIP.
///
/// Se conserva la estructura de carpetas (`/`), pero cada componente se
/// neutraliza: separadores de Windows, `..`, caracteres de control, `:`, `*`,
/// `?`, `"`, `<`, `>`, `|` y nombres de dispositivo reservados. Así una imagen
/// manipulada no puede generar entradas con *Zip Slip* al extraer el paquete.
fn sanitize_component(raw: &str) -> Option<String> {
    let mapped: String = raw
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|') {
                '_'
            } else {
                c
            }
        })
        .collect();
    // Windows recorta puntos/espacios finales; tras el recorte, "." y ".." o
    // un componente vacío no representan un nombre utilizable.
    let candidate = mapped.trim_end_matches(['.', ' ']);
    if candidate.is_empty() {
        return None;
    }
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
    Some(if reserved {
        format!("_{candidate}")
    } else {
        candidate.to_string()
    })
}

fn safe_name(name: &str) -> String {
    let parts: Vec<String> = name
        .split(['/', '\\'])
        .filter_map(sanitize_component)
        .collect();
    if parts.is_empty() {
        "archivo.bin".to_string()
    } else {
        parts.join("/")
    }
}

/// Garantiza un nombre único dentro del ZIP: si ya existe, añade `_2`, `_3`…
/// antes de la extensión. Evita que dos archivos recuperados homónimos se
/// sobrescriban al extraer el paquete.
pub(crate) fn dedupe_name(base: &str, used: &mut std::collections::HashSet<String>) -> String {
    if used.insert(base.to_string()) {
        return base.to_string();
    }
    let (stem, ext) = match base.rsplit_once('.') {
        Some((stem, ext)) if !stem.is_empty() => (stem.to_string(), Some(ext.to_string())),
        _ => (base.to_string(), None),
    };
    let mut n: u64 = 2;
    loop {
        let candidate = match &ext {
            Some(ext) => format!("{stem}_{n}.{ext}"),
            None => format!("{base}_{n}"),
        };
        if used.insert(candidate.clone()) {
            return candidate;
        }
        n = n.saturating_add(1);
    }
}

/// Expone el saneado para el exportador de recuperación múltiple.
pub(crate) fn safe_zip_entry_name(name: &str) -> String {
    safe_name(name)
}

/// Escritor ZIP incremental. Permite volcar cada archivo al destino sin
/// retenerlo en RAM ni materializar el ZIP completo antes de escribirlo.
pub struct ZipStreamWriter<W: Write + Seek> {
    writer: zip::ZipWriter<W>,
    options: zip::write::SimpleFileOptions,
}

impl<W: Write + Seek> ZipStreamWriter<W> {
    pub fn new(writer: W) -> Self {
        Self {
            writer: zip::ZipWriter::new(writer),
            // ZIP64 siempre activo: un archivo recuperado (o un artefacto de
            // carving) puede superar los 4 GiB y el crate abortaría la entrada
            // con "Large file option has not been set" a mitad del paquete.
            // El sobrecoste es una cabecera extra por entrada, no un límite.
            options: zip::write::SimpleFileOptions::default()
                .compression_method(zip::CompressionMethod::Deflated)
                .large_file(true),
        }
    }

    /// Abre una entrada con el nombre saneado igual que el TS.
    pub fn start_file(&mut self, name: &str) -> EngineResult<()> {
        self.writer
            .start_file(safe_name(name), self.options)
            .map_err(|e| EngineError::internal(format!("Error construyendo ZIP: {e}")))
    }

    /// Finaliza el archivo y devuelve el writer subyacente.
    pub fn finish(self) -> EngineResult<W> {
        self.writer
            .finish()
            .map_err(|e| EngineError::internal(format!("Error finalizando ZIP: {e}")))
    }
}

impl<W: Write + Seek> Write for ZipStreamWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.writer.write(buf)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

/// buildZipArchive del TS (aquí con crate zip 2, método Deflated).
#[cfg(test)]
pub fn build_zip_archive(entries: &[ZipInputEntry]) -> EngineResult<Vec<u8>> {
    let mut writer = ZipStreamWriter::new(std::io::Cursor::new(Vec::new()));
    for entry in entries {
        writer.start_file(&entry.name)?;
        writer
            .write_all(&entry.data)
            .map_err(|e| EngineError::internal(format!("Error escribiendo entrada ZIP: {e}")))?;
    }
    let cursor = writer.finish()?;
    Ok(cursor.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    fn read_entries(bytes: &[u8]) -> Vec<(String, Vec<u8>)> {
        let mut archive = zip::ZipArchive::new(Cursor::new(bytes.to_vec()))
            .expect("el ZIP generado debe ser legible");
        let mut out = Vec::new();
        for i in 0..archive.len() {
            let mut file = archive.by_index(i).expect("entrada ZIP válida");
            let name = file.name().to_string();
            let mut data = Vec::new();
            file.read_to_end(&mut data).expect("lectura de entrada");
            out.push((name, data));
        }
        out
    }

    #[test]
    fn build_zip_archive_roundtrip() {
        let entries = vec![
            ZipInputEntry {
                name: "carpeta/archivo.txt".to_string(),
                data: b"hola mundo".to_vec(),
            },
            ZipInputEntry {
                name: "binario.dat".to_string(),
                data: (0..=255u8).collect(),
            },
            ZipInputEntry {
                name: String::new(),
                data: b"sin nombre".to_vec(),
            },
        ];

        let bytes = build_zip_archive(&entries).expect("debe construir el ZIP");
        assert!(bytes.starts_with(b"PK\x03\x04"));

        let decoded = read_entries(&bytes);
        assert_eq!(decoded.len(), 3);
        assert_eq!(decoded[0].0, "carpeta/archivo.txt");
        assert_eq!(decoded[0].1, b"hola mundo");
        assert_eq!(decoded[1].0, "binario.dat");
        assert_eq!(decoded[1].1, (0..=255u8).collect::<Vec<u8>>());
        // El TS sustituye un nombre vacío por 'archivo.bin'.
        assert_eq!(decoded[2].0, "archivo.bin");
        assert_eq!(decoded[2].1, b"sin nombre");
    }

    #[test]
    fn zip_entries_enable_zip64_for_files_over_4gib() {
        let bytes = build_zip_archive(&[ZipInputEntry {
            name: "grande.bin".to_string(),
            data: b"x".to_vec(),
        }])
        .expect("debe construir el ZIP");

        // Cabecera local: los tamaños van como 0xFFFFFFFF y los reales en el
        // campo extra ZIP64, de modo que la entrada admite más de 4 GiB.
        assert_eq!(&bytes[0..4], b"PK\x03\x04");
        let compressed = u32::from_le_bytes(bytes[18..22].try_into().expect("4 bytes"));
        let uncompressed = u32::from_le_bytes(bytes[22..26].try_into().expect("4 bytes"));
        assert_eq!(compressed, u32::MAX);
        assert_eq!(uncompressed, u32::MAX);
        // El ZIP generado sigue siendo legible por lectores estándar.
        assert_eq!(read_entries(&bytes)[0].1, b"x");
    }

    #[test]
    fn build_zip_archive_sanitizes_paths_like_ts() {
        let bytes = build_zip_archive(&[ZipInputEntry {
            name: "/../evil.txt".to_string(),
            data: b"x".to_vec(),
        }])
        .expect("debe construir el ZIP");

        let decoded = read_entries(&bytes);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].0, "evil.txt");
    }

    #[test]
    fn zip_entry_names_block_traversal_and_windows_devices() {
        // Separadores de Windows, componentes ".." y unidades no escapan del
        // destino al extraer.
        assert_eq!(safe_name("../../etc/passwd"), "etc/passwd");
        assert_eq!(
            safe_name("..\\..\\Windows\\System32\\evil.dll"),
            "Windows/System32/evil.dll"
        );
        assert_eq!(safe_name("C:\\temp\\x.txt"), "C_/temp/x.txt");
        assert_eq!(safe_name("a/./b/../c.txt"), "a/b/c.txt");
        assert_eq!(safe_name("/../evil.txt"), "evil.txt");
        // Nombres de dispositivo y caracteres inválidos de Windows.
        assert_eq!(safe_name("NUL"), "_NUL");
        assert_eq!(safe_name("con.txt"), "_con.txt");
        assert_eq!(safe_name("a\u{0}b\u{1}.txt"), "a_b_.txt");
        assert_eq!(safe_name("report."), "report");
        // Sin nombre utilizable → nombre de reserva.
        assert_eq!(safe_name(""), "archivo.bin");
        assert_eq!(safe_name("..."), "archivo.bin");
    }

    #[test]
    fn zip_entry_names_are_unique_to_avoid_overwrites() {
        let mut used = std::collections::HashSet::new();
        assert_eq!(dedupe_name("a.txt", &mut used), "a.txt");
        assert_eq!(dedupe_name("a.txt", &mut used), "a_2.txt");
        assert_eq!(dedupe_name("a.txt", &mut used), "a_3.txt");
        assert_eq!(dedupe_name(".bashrc", &mut used), ".bashrc");
        assert_eq!(dedupe_name(".bashrc", &mut used), ".bashrc_2");
        assert_eq!(dedupe_name("sin_extension", &mut used), "sin_extension");
        assert_eq!(dedupe_name("sin_extension", &mut used), "sin_extension_2");
    }

    #[test]
    fn build_zip_archive_without_entries_is_valid_empty_zip() {
        let bytes = build_zip_archive(&[]).expect("debe construir el ZIP vacío");
        let decoded = read_entries(&bytes);
        assert!(decoded.is_empty());
    }

    #[test]
    fn zip_stream_writer_writes_to_disk_incrementally() {
        let dir = std::env::temp_dir().join(format!(
            "zainder-zip-stream-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("directorio temporal");
        let path = dir.join("stream.zip");

        {
            let file = std::fs::File::create(&path).expect("crear ZIP");
            let mut zip = ZipStreamWriter::new(std::io::BufWriter::new(file));
            zip.start_file("carpeta/uno.txt").expect("entrada uno");
            zip.write_all(b"contenido uno").expect("escribir uno");
            zip.start_file("_MANIFIESTO.txt").expect("manifiesto");
            zip.write_all(b"manifiesto").expect("escribir manifiesto");
            let buffered = zip.finish().expect("finalizar ZIP");
            let file = buffered.into_inner().expect("volcar buffer");
            file.sync_all().expect("sincronizar");
        }

        let bytes = std::fs::read(&path).expect("leer ZIP");
        let decoded = read_entries(&bytes);
        assert_eq!(decoded.len(), 2);
        assert_eq!(decoded[0].0, "carpeta/uno.txt");
        assert_eq!(decoded[0].1, b"contenido uno");
        assert_eq!(decoded[1].0, "_MANIFIESTO.txt");
        assert_eq!(decoded[1].1, b"manifiesto");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
