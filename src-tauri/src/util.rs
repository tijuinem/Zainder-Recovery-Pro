//! Rutas de datos, timestamps y utilidades compartidas (puerto parcial de
//! las constantes process.cwd()/data de server/db.ts, engineCore.ts, routes.ts).

use std::path::PathBuf;
use std::sync::OnceLock;

use chrono::{SecondsFormat, Utc};
use serde::{Deserialize, Serialize};

/// Directorio base de datos de la aplicación.
/// - Si se define `PORTABLE_EXECUTABLE_DIR` (modo portable de instaladores) → ese directorio.
/// - Si el directorio del ejecutable admite escritura (portable manual) → `<exe>/data`.
/// - En otro caso (instalado en Program Files) → `%APPDATA%\ZainderRecoveryPro`.
pub fn app_base_dir() -> PathBuf {
    static BASE: OnceLock<PathBuf> = OnceLock::new();
    BASE.get_or_init(|| {
        if let Ok(p) = std::env::var("PORTABLE_EXECUTABLE_DIR") {
            if !p.trim().is_empty() {
                return PathBuf::from(p);
            }
        }
        let exe_dir = std::env::current_exe()
            .ok()
            .and_then(|p| p.parent().map(PathBuf::from));
        if let Some(exe_dir) = exe_dir {
            let probe = exe_dir.join("data");
            if probe.is_dir() || std::fs::create_dir_all(&probe).is_ok() {
                return exe_dir;
            }
        }
        let appdata = std::env::var("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|_| PathBuf::from("."));
        appdata.join("ZainderRecoveryPro")
    })
    .clone()
}

pub fn data_dir() -> PathBuf {
    let d = app_base_dir().join("data");
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn uploads_dir() -> PathBuf {
    let d = data_dir().join("uploads");
    let _ = std::fs::create_dir_all(&d);
    d
}

pub fn recovered_dir() -> PathBuf {
    data_dir().join("recovered")
}

pub fn images_dir() -> PathBuf {
    data_dir().join("images")
}

pub fn carved_dir() -> PathBuf {
    data_dir().join("carved")
}

pub fn samples_dir() -> PathBuf {
    data_dir().join("samples")
}

pub fn db_path() -> PathBuf {
    data_dir().join("sectorguard.db")
}

/// Equivalente a `new Date().toISOString()` (ISO-8601 con milisegundos y Z).
pub fn utc_now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

/// Equivalente a la lectura opcional de DECISIONS.md en /api/contract.
pub const DECISIONS_MD: &str = include_str!("../../DECISIONS.md");

/// UUID v4 en minúsculas.
pub fn new_uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

/// SHA-256 de un conjunto de bytes (helper).
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(bytes);
    hex::encode(h.finalize())
}

/// SHA-256 en streaming de un archivo (equivalente a hash en chunks del TS).
pub fn sha256_file(path: &std::path::Path) -> std::io::Result<String> {
    sha256_file_prefix(path, u64::MAX)
}

/// SHA-256 de los primeros `max_bytes` de un archivo (o dispositivo).
/// Se usa para la huella base del triaje: recorrer un disco de varios TB
/// completo bloquearía la operación durante horas.
pub fn sha256_file_prefix(path: &std::path::Path, max_bytes: u64) -> std::io::Result<String> {
    sha256_file_streaming(path, max_bytes, |_, _| {}, &|| false)
}

/// SHA-256 en streaming con progreso y cancelación cooperativa.
///
/// Hashea hasta `max_bytes` (o hasta EOF) en bloques de 4 MiB. `on_progress`
/// recibe `(bytes_procesados, total_solicitado)` tras cada bloque y
/// `is_cancelled` se consulta antes de cada lectura: si devuelve `true`, se
/// aborta con `ErrorKind::Interrupted` para que el motor lo traduzca a
/// `CANCELLED` sin confundirlo con un fallo de E/S del disco.
pub fn sha256_file_streaming(
    path: &std::path::Path,
    max_bytes: u64,
    mut on_progress: impl FnMut(u64, u64),
    is_cancelled: &dyn Fn() -> bool,
) -> std::io::Result<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    // 4 MiB reduce el número de syscalls en discos grandes sin reservar
    // memoria desproporcionada.
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut done: u64 = 0;
    while done < max_bytes {
        if is_cancelled() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "verificación de integridad cancelada por el usuario",
            ));
        }
        let remaining = usize::try_from(max_bytes - done).unwrap_or(usize::MAX);
        let want = buf.len().min(remaining);
        let n = f.read(&mut buf[..want])?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        done += n as u64;
        on_progress(done, max_bytes);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Estado interno serializable de SHA-256. Permite reanudar el hash de un
/// archivo/dispositivo de varios TB tras cerrar la app sin volver a leer lo ya
/// procesado. `total_len` debe ser múltiplo de 64 para que no haya bytes
/// pendientes en el búfer; los checkpoints se guardan en ese punto.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Sha256State {
    pub state: [u32; 8],
    pub total_len: u64,
}

const SHA256_IV: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

/// SHA-256 incremental cuyo estado interno se puede exportar y reanudar.
/// Usa `sha2::compress256` (feature `compress`) para mantener el hash
/// **estándar**: el digest final es idéntico al de `sha2::Sha256`.
pub struct ResumableSha256 {
    state: [u32; 8],
    buffer: Vec<u8>,
    total_len: u64,
}

impl Default for ResumableSha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl ResumableSha256 {
    pub fn new() -> Self {
        Self {
            state: SHA256_IV,
            buffer: Vec::with_capacity(64),
            total_len: 0,
        }
    }

    /// Reanuda desde un checkpoint válido (longitud múltiplo de 64).
    pub fn from_checkpoint(cp: &Sha256State) -> Option<Self> {
        if cp.total_len % 64 != 0 {
            return None;
        }
        Some(Self {
            state: cp.state,
            buffer: Vec::with_capacity(64),
            total_len: cp.total_len,
        })
    }

    /// Exporta el estado solo si no hay bytes pendientes en el búfer. Como los
    /// checkpoints se toman en múltiplos de 64, siempre debería haber uno.
    pub fn checkpoint(&self) -> Option<Sha256State> {
        if self.buffer.is_empty() {
            Some(Sha256State {
                state: self.state,
                total_len: self.total_len,
            })
        } else {
            None
        }
    }

    pub fn update(&mut self, mut data: &[u8]) {
        use sha2::digest::generic_array::GenericArray;
        self.total_len = self.total_len.saturating_add(data.len() as u64);

        if !self.buffer.is_empty() {
            let need = 64 - self.buffer.len();
            let take = need.min(data.len());
            self.buffer.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buffer.len() == 64 {
                let block = GenericArray::clone_from_slice(&self.buffer);
                sha2::compress256(&mut self.state, &[block]);
                self.buffer.clear();
            }
        }

        let mut chunks = data.chunks_exact(64);
        for chunk in &mut chunks {
            let block = GenericArray::clone_from_slice(chunk);
            sha2::compress256(&mut self.state, &[block]);
        }
        let remainder = chunks.remainder();
        if !remainder.is_empty() {
            self.buffer.extend_from_slice(remainder);
        }
    }

    /// Aplica el padding SHA-256 y devuelve el digest big-endian.
    pub fn finalize(mut self) -> [u8; 32] {
        use sha2::digest::generic_array::GenericArray;
        let bit_len = self.total_len.wrapping_mul(8);
        self.buffer.push(0x80);
        while self.buffer.len() % 64 != 56 {
            self.buffer.push(0);
        }
        self.buffer.extend_from_slice(&bit_len.to_be_bytes());
        for chunk in self.buffer.chunks_exact(64) {
            let block = GenericArray::clone_from_slice(chunk);
            sha2::compress256(&mut self.state, &[block]);
        }
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    pub fn hex_digest(self) -> String {
        hex::encode(self.finalize())
    }
}

/// Escritura JSON atómica (tmp sincronizado + reemplazo con `MoveFileExW`).
/// Se usa para checkpoints de verificación: un corte no deja un JSON truncado.
pub fn write_json_atomic<T: Serialize>(path: &std::path::Path, value: &T) -> std::io::Result<()> {
    use std::io::Write;
    let json = serde_json::to_string_pretty(value)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension("tmp");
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
        let from = to_wide(&tmp.to_string_lossy());
        let to = to_wide(&path.to_string_lossy());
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

/// Marca de tiempo de modificación en milisegundos desde UNIX_EPOCH, si existe.
pub fn mtime_ms(path: &std::path::Path) -> Option<u64> {
    std::fs::metadata(path)
        .ok()
        .and_then(|m| m.modified().ok())
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_millis() as u64)
}

/// Base64 estándar con padding (equivale a `Buffer.from(bytes).toString('base64')`).
pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

/// Decodifica base64 de forma tolerante, como `Buffer.from(s, 'base64')`:
/// acepta base64 estándar y base64url, ignora espacios/caracteres inválidos y
/// se detiene en el primer `=`.
pub fn base64_decode(s: &str) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut rev = [255u8; 256];
    for (i, c) in TABLE.iter().enumerate() {
        rev[*c as usize] = i as u8;
    }
    // Alfabeto base64url aceptado por Node.
    rev[b'-' as usize] = 62;
    rev[b'_' as usize] = 63;

    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc: u32 = 0;
    let mut bits: u32 = 0;
    for b in s.bytes() {
        if b == b'=' {
            break;
        }
        let v = rev[b as usize];
        if v == 255 {
            continue;
        }
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// Clasificación de categoría de archivo (usada por parsers y carving).
pub fn mime_for_ext(ext: &str) -> &'static str {
    match ext.to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html",
        "js" | "mjs" => "application/javascript",
        "css" => "text/css",
        "json" => "application/json",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "avif" => "image/avif",
        "heic" | "heif" => "image/heic",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "txt" => "text/plain",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::{
        base64_decode, base64_encode, sha256_file_prefix, sha256_file_streaming, sha256_hex,
        ResumableSha256, Sha256State,
    };

    #[test]
    fn resumable_sha256_matches_standard_for_all_lengths() {
        use sha2::{Digest, Sha256};
        for len in [0usize, 1, 55, 56, 63, 64, 65, 127, 128, 1000, 4099] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut hasher = ResumableSha256::new();
            hasher.update(&data);
            assert_eq!(
                hasher.hex_digest(),
                hex::encode(Sha256::digest(&data)),
                "len={len}"
            );
        }
    }

    #[test]
    fn resumable_sha256_resumes_from_checkpoint() {
        use sha2::{Digest, Sha256};
        let data: Vec<u8> = (0..10_000).map(|i| (i % 253) as u8).collect();
        let split = 6400; // múltiplo de 64
        let mut first = ResumableSha256::new();
        first.update(&data[..split]);
        let checkpoint = first.checkpoint().expect("checkpoint alineado");
        let mut second =
            ResumableSha256::from_checkpoint(&checkpoint).expect("reanudar checkpoint");
        second.update(&data[split..]);
        assert_eq!(second.hex_digest(), hex::encode(Sha256::digest(&data)));
    }

    #[test]
    fn resumable_sha256_rejects_unaligned_checkpoint() {
        let checkpoint = Sha256State {
            state: [0u32; 8],
            total_len: 63,
        };
        assert!(ResumableSha256::from_checkpoint(&checkpoint).is_none());
    }

    #[test]
    fn sha256_file_prefix_stops_at_limit() {
        let path = std::env::temp_dir().join(format!("zainder-prefix-{}.bin", std::process::id()));
        std::fs::write(&path, b"abcdef").expect("write temp file");
        let digest = sha256_file_prefix(&path, 3).expect("prefix hash");
        let _ = std::fs::remove_file(&path);
        assert_eq!(digest, sha256_hex(b"abc"));
    }

    #[test]
    fn sha256_file_streaming_reports_progress_and_matches_full_hash() {
        let path = std::env::temp_dir().join(format!("zainder-stream-{}.bin", std::process::id()));
        let payload = vec![0x5Au8; 3 * 1024 * 1024 + 7];
        std::fs::write(&path, &payload).expect("write temp file");

        let mut seen: Vec<(u64, u64)> = Vec::new();
        let digest = sha256_file_streaming(
            &path,
            payload.len() as u64,
            |done, total| seen.push((done, total)),
            &|| false,
        )
        .expect("streaming hash");
        let _ = std::fs::remove_file(&path);

        assert_eq!(digest, sha256_hex(&payload));
        assert!(!seen.is_empty(), "debe reportar al menos un bloque");
        assert_eq!(
            seen.last().map(|(done, _)| *done),
            Some(payload.len() as u64)
        );
        assert!(seen.iter().all(|(_, total)| *total == payload.len() as u64));
    }

    #[test]
    fn sha256_file_streaming_aborts_when_cancelled() {
        let path = std::env::temp_dir().join(format!("zainder-cancel-{}.bin", std::process::id()));
        std::fs::write(&path, vec![0u8; 1024]).expect("write temp file");
        let err = sha256_file_streaming(&path, 1024, |_, _| {}, &|| true)
            .expect_err("debe cancelarse antes de leer");
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.kind(), std::io::ErrorKind::Interrupted);
    }

    #[test]
    fn base64_encode_matches_rfc4648_vectors() {
        // Vectores clásicos de RFC 4648 (los mismos que produce Node).
        let cases: [(&[u8], &str); 7] = [
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
        ];
        for (raw, encoded) in cases {
            assert_eq!(base64_encode(raw), encoded);
            assert_eq!(base64_decode(encoded), raw.to_vec());
        }
    }

    #[test]
    fn base64_decode_accepts_base64url_and_is_tolerant() {
        // [0xfb, 0xff] -> "+/8=" estándar / "-_8=" base64url.
        assert_eq!(base64_encode(&[0xfb, 0xff]), "+/8=");
        assert_eq!(base64_decode("+/8="), vec![0xfb, 0xff]);
        assert_eq!(base64_decode("-_8="), vec![0xfb, 0xff]);

        // Espacios, saltos de línea y caracteres inválidos se ignoran.
        assert_eq!(base64_decode("Zm9v\n YmFy"), b"foobar");
        assert_eq!(base64_decode("Zm9v!!YmFy"), b"foobar");
        assert_eq!(base64_decode(""), Vec::<u8>::new());
    }
}
