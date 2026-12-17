//! Verificación de integridad completa reanudable.
//!
//! El hash es SHA-256 **estándar** (compatible con `sha256sum`), pero su estado
//! interno se persiste cada 256 MiB. Si la app se cierra o el usuario cancela,
//! la siguiente verificación continúa desde el último checkpoint en lugar de
//! releer un disco de varios TB desde el principio.
//!
//! El checkpoint incluye la huella del dispositivo, rutas, tamaños y mtime del
//! clon: si la imagen se regeneró o el origen cambió, se descarta y se empieza
//! de cero para no comparar datos de ejecuciones distintas.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::contract::{AuditStatus, DiskDevice, EngineErrorCode, EngineProgressEvent};
use crate::error::{EngineError, EngineResult};
use crate::util::{
    data_dir, mtime_ms, utc_now_iso, write_json_atomic, ResumableSha256, Sha256State,
};

const CHECKPOINT_VERSION: u32 = 1;
const HASH_CHUNK_BYTES: usize = 4 * 1024 * 1024;
/// Cada cuántos bytes se persiste el estado intermedio. 256 MiB limita la
/// pérdida por un corte sin multiplicar los fsync en discos enormes.
const CHECKPOINT_INTERVAL_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HashCheckpoint {
    pub version: u32,
    pub source_fingerprint: String,
    pub source_path: String,
    pub source_bytes: u64,
    pub image_path: String,
    pub image_bytes: u64,
    #[serde(default)]
    pub image_mtime_ms: Option<u64>,
    #[serde(default)]
    pub source_mtime_ms: Option<u64>,
    #[serde(default)]
    pub image_state: Option<Sha256State>,
    #[serde(default)]
    pub image_hashed: u64,
    #[serde(default)]
    pub image_done: bool,
    #[serde(default)]
    pub image_sha256: Option<String>,
    #[serde(default)]
    pub source_state: Option<Sha256State>,
    #[serde(default)]
    pub source_hashed: u64,
    #[serde(default)]
    pub source_done: bool,
    #[serde(default)]
    pub source_sha256: Option<String>,
    pub updated_at: String,
}

#[derive(Clone, Copy)]
struct CheckpointIdentity<'a> {
    fingerprint: &'a str,
    source_path: &'a str,
    source_bytes: u64,
    image_path: &'a str,
    image_bytes: u64,
    image_mtime_ms: Option<u64>,
    source_mtime_ms: Option<u64>,
}

impl HashCheckpoint {
    fn new(identity: &CheckpointIdentity<'_>) -> Self {
        Self {
            version: CHECKPOINT_VERSION,
            source_fingerprint: identity.fingerprint.to_string(),
            source_path: identity.source_path.to_string(),
            source_bytes: identity.source_bytes,
            image_path: identity.image_path.to_string(),
            image_bytes: identity.image_bytes,
            image_mtime_ms: identity.image_mtime_ms,
            source_mtime_ms: identity.source_mtime_ms,
            image_state: None,
            image_hashed: 0,
            image_done: false,
            image_sha256: None,
            source_state: None,
            source_hashed: 0,
            source_done: false,
            source_sha256: None,
            updated_at: utc_now_iso(),
        }
    }

    fn matches(&self, identity: &CheckpointIdentity<'_>) -> bool {
        self.version == CHECKPOINT_VERSION
            && self.source_fingerprint == identity.fingerprint
            && self.source_path == identity.source_path
            && self.source_bytes == identity.source_bytes
            && self.image_path == identity.image_path
            && self.image_bytes == identity.image_bytes
            && mtime_compatible(self.image_mtime_ms, identity.image_mtime_ms)
            && mtime_compatible(self.source_mtime_ms, identity.source_mtime_ms)
    }
}

/// Un `mtime` desconocido (p. ej. un dispositivo físico) no invalida el
/// checkpoint; solo se compara cuando ambos lados lo conocen.
fn mtime_compatible(stored: Option<u64>, current: Option<u64>) -> bool {
    match (stored, current) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

fn checkpoint_path(session_id: &str) -> PathBuf {
    let safe = session_id.replace(['/', '\\', ':', '*', '?', '"', '<', '>', '|'], "_");
    data_dir()
        .join("hashes")
        .join(format!("{safe}.sha256.json"))
}

/// Elimina el checkpoint de una sesión (best-effort) al borrarla.
pub fn remove_checkpoint(session_id: &str) {
    let _ = std::fs::remove_file(checkpoint_path(session_id));
}

fn load_checkpoint(path: &Path) -> Option<HashCheckpoint> {
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn save_checkpoint(path: &Path, checkpoint: &HashCheckpoint) -> EngineResult<()> {
    write_json_atomic(path, checkpoint).map_err(EngineError::from)
}

fn cancelled_error() -> EngineError {
    EngineError::new(
        EngineErrorCode::CANCELLED,
        "verificación de integridad cancelada por el usuario",
        true,
    )
}

#[derive(Debug)]
struct FileHashResult {
    sha256: String,
    hashed_bytes: u64,
    resumed: bool,
}

/// Hashea `total_bytes` desde `path`, reanudando desde `initial` si existe.
/// `on_checkpoint` se invoca cada 256 MiB (y antes de abortar) para persistir
/// el estado; `on_progress` recibe `(procesados, total)` en cada bloque.
fn hash_file_with_resume(
    path: &Path,
    total_bytes: u64,
    initial: Option<&Sha256State>,
    mut on_checkpoint: impl FnMut(&Sha256State, u64) -> EngineResult<()>,
    mut on_progress: impl FnMut(u64, u64),
    is_cancelled: &dyn Fn() -> bool,
) -> EngineResult<FileHashResult> {
    let resumed = initial.is_some();
    let mut hasher = match initial {
        Some(state) => ResumableSha256::from_checkpoint(state).ok_or_else(|| {
            EngineError::internal(
                "Checkpoint SHA-256 inválido: la longitud no está alineada a 64 bytes.",
            )
        })?,
        None => ResumableSha256::new(),
    };
    let mut hashed = initial.map(|s| s.total_len).unwrap_or(0);
    if hashed > total_bytes {
        return Err(EngineError::internal(
            "Checkpoint SHA-256 inconsistente: apunta más allá del tamaño actual.",
        ));
    }

    let mut file = File::open(path)?;
    if hashed > 0 {
        file.seek(SeekFrom::Start(hashed))?;
    }

    let mut buf = vec![0u8; HASH_CHUNK_BYTES];
    let mut last_checkpoint = hashed;
    while hashed < total_bytes {
        if is_cancelled() {
            if let Some(state) = hasher.checkpoint() {
                on_checkpoint(&state, hashed)?;
            }
            return Err(cancelled_error());
        }
        let remaining = usize::try_from(total_bytes - hashed).unwrap_or(usize::MAX);
        let want = buf.len().min(remaining);
        let n = match file.read(&mut buf[..want]) {
            Ok(n) => n,
            Err(err) => {
                // Guarda lo ya procesado para no perder el avance por un
                // sector defectuoso o un timeout.
                if let Some(state) = hasher.checkpoint() {
                    let _ = on_checkpoint(&state, hashed);
                }
                return Err(EngineError::from(err));
            }
        };
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        hashed += n as u64;
        on_progress(hashed, total_bytes);
        if hashed.saturating_sub(last_checkpoint) >= CHECKPOINT_INTERVAL_BYTES {
            if let Some(state) = hasher.checkpoint() {
                on_checkpoint(&state, hashed)?;
                last_checkpoint = hashed;
            }
        }
    }

    Ok(FileHashResult {
        sha256: hasher.hex_digest(),
        hashed_bytes: hashed,
        resumed,
    })
}

fn clone_missing_json(
    session_id: &str,
    device: &DiskDevice,
    source_bytes: u64,
    verified_at: String,
) -> Value {
    json!({
        "mode": "full",
        "hashKind": "sha256",
        "clonePresent": false,
        "initialSha256": Value::Null,
        "currentSha256": Value::Null,
        "sourceSha256": Value::Null,
        "imageSha256": Value::Null,
        "intact": false,
        "partial": false,
        "sizesMatch": false,
        "imageBytes": 0,
        "sourceBytes": source_bytes,
        "imageComplete": false,
        "sourceComplete": false,
        "hashedBytes": 0,
        "totalBytes": source_bytes,
        "resumed": false,
        "verifiedAt": verified_at,
        "auditLogs": [{
            "sessionId": session_id,
            "timestamp": verified_at,
            "level": 2,
            "operation": "VERIFY_FULL_INTEGRITY",
            "targetDevice": device.display_name,
            "offsetLba": 0,
            "lengthBytes": 0,
            "status": AuditStatus::Warn,
            "detail": "No se encontró el clon en disco; no se pudo verificar la integridad completa.",
        }],
    })
}

/// Verificación completa reanudable del clon contra el origen.
pub fn verify_full_resumable_operation(
    session_id: &str,
    device: &DiskDevice,
    image_path: &str,
    is_cancelled: Option<&dyn Fn() -> bool>,
    on_progress: &dyn Fn(EngineProgressEvent),
) -> EngineResult<Value> {
    let verified_at = utc_now_iso();
    let source_bytes = device.capacity_bytes;

    let image_meta = if image_path.is_empty() {
        None
    } else {
        std::fs::metadata(image_path).ok()
    };
    let image_bytes = image_meta.as_ref().map(|m| m.len()).unwrap_or(0);
    if image_meta.is_none() {
        return Ok(clone_missing_json(
            session_id,
            device,
            source_bytes,
            verified_at,
        ));
    }

    let image_mtime_ms = mtime_ms(Path::new(image_path));
    let source_mtime_ms = mtime_ms(Path::new(&device.source_path));
    let identity = CheckpointIdentity {
        fingerprint: &crate::imaging::device_fingerprint(device),
        source_path: &device.source_path,
        source_bytes,
        image_path,
        image_bytes,
        image_mtime_ms,
        source_mtime_ms,
    };
    let checkpoint_file = checkpoint_path(session_id);
    let mut checkpoint = load_checkpoint(&checkpoint_file)
        .filter(|c| c.matches(&identity))
        .unwrap_or_else(|| HashCheckpoint::new(&identity));
    // Un checkpoint ya completado no es una caché: si el usuario vuelve a
    // verificar, se relee todo. La reanudación solo sirve para operaciones
    // interrumpidas (una de las dos fases aún sin terminar).
    if checkpoint.image_done && checkpoint.source_done {
        checkpoint = HashCheckpoint::new(&identity);
    }

    let cancelled = || is_cancelled.map(|f| f()).unwrap_or(false);
    let mut resumed = false;

    // ---- clon (0..50 %) ----
    let image_result = if checkpoint.image_done
        && checkpoint.image_sha256.is_some()
        && checkpoint.image_hashed == image_bytes
    {
        resumed = true;
        FileHashResult {
            sha256: checkpoint.image_sha256.clone().unwrap_or_default(),
            hashed_bytes: checkpoint.image_hashed,
            resumed: true,
        }
    } else {
        on_progress(EngineProgressEvent {
            operation_id: format!("verify-full-{session_id}"),
            session_id: session_id.to_string(),
            level: 2,
            stage: "VERIFY_CLONE_START".to_string(),
            percent: 0,
            bytes_processed: checkpoint.image_hashed,
            current_lba: 0,
            message: if checkpoint.image_hashed > 0 {
                format!(
                    "Reanudando SHA-256 del clon desde {} de {} bytes...",
                    checkpoint.image_hashed, image_bytes
                )
            } else {
                format!("Verificando integridad completa: clon de {image_bytes} bytes...")
            },
            timestamp: utc_now_iso(),
        });
        let initial_state = checkpoint.image_state.clone();
        let mut last_pct: i64 = -1;
        let result = {
            let mut on_checkpoint = |state: &Sha256State, hashed: u64| {
                checkpoint.image_state = Some(state.clone());
                checkpoint.image_hashed = hashed;
                checkpoint.updated_at = utc_now_iso();
                save_checkpoint(&checkpoint_file, &checkpoint)
            };
            let mut on_chunk = |done: u64, total: u64| {
                let pct = ((done as f64 / total.max(1) as f64) * 50.0).round() as i64;
                if pct != last_pct {
                    last_pct = pct;
                    on_progress(EngineProgressEvent {
                        operation_id: format!("verify-full-{session_id}"),
                        session_id: session_id.to_string(),
                        level: 2,
                        stage: "VERIFY_CLONE".to_string(),
                        percent: pct.clamp(0, 50),
                        bytes_processed: done,
                        current_lba: 0,
                        message: format!(
                            "Leyendo clon para SHA-256: {} / {} bytes...",
                            done, total
                        ),
                        timestamp: utc_now_iso(),
                    });
                }
            };
            hash_file_with_resume(
                Path::new(image_path),
                image_bytes,
                initial_state.as_ref(),
                &mut on_checkpoint,
                &mut on_chunk,
                &cancelled,
            )?
        };
        resumed |= result.resumed;
        if result.hashed_bytes != image_bytes {
            return Err(EngineError::internal(format!(
                "El clon se truncó durante la verificación: se leyeron {} de {} bytes.",
                result.hashed_bytes, image_bytes
            )));
        }
        checkpoint.image_done = true;
        checkpoint.image_hashed = result.hashed_bytes;
        checkpoint.image_sha256 = Some(result.sha256.clone());
        checkpoint.updated_at = utc_now_iso();
        save_checkpoint(&checkpoint_file, &checkpoint)?;
        result
    };

    // ---- origen (50..98 %) ----
    let source_result = if checkpoint.source_done
        && checkpoint.source_sha256.is_some()
        && checkpoint.source_hashed == source_bytes
    {
        resumed = true;
        FileHashResult {
            sha256: checkpoint.source_sha256.clone().unwrap_or_default(),
            hashed_bytes: checkpoint.source_hashed,
            resumed: true,
        }
    } else {
        on_progress(EngineProgressEvent {
            operation_id: format!("verify-full-{session_id}"),
            session_id: session_id.to_string(),
            level: 2,
            stage: "VERIFY_SOURCE_START".to_string(),
            percent: 50,
            bytes_processed: checkpoint.source_hashed,
            current_lba: 0,
            message: if checkpoint.source_hashed > 0 {
                format!(
                    "Reanudando SHA-256 del origen desde {} de {} bytes...",
                    checkpoint.source_hashed, source_bytes
                )
            } else {
                format!("Clon hasheado. Leyendo origen ({source_bytes} bytes) en solo lectura...")
            },
            timestamp: utc_now_iso(),
        });
        let initial_state = checkpoint.source_state.clone();
        let mut last_pct: i64 = -1;
        let result = {
            let mut on_checkpoint = |state: &Sha256State, hashed: u64| {
                checkpoint.source_state = Some(state.clone());
                checkpoint.source_hashed = hashed;
                checkpoint.updated_at = utc_now_iso();
                save_checkpoint(&checkpoint_file, &checkpoint)
            };
            let mut on_chunk = |done: u64, total: u64| {
                let pct = 50 + ((done as f64 / total.max(1) as f64) * 48.0).round() as i64;
                if pct != last_pct {
                    last_pct = pct;
                    on_progress(EngineProgressEvent {
                        operation_id: format!("verify-full-{session_id}"),
                        session_id: session_id.to_string(),
                        level: 2,
                        stage: "VERIFY_SOURCE".to_string(),
                        percent: pct.clamp(50, 98),
                        bytes_processed: done,
                        current_lba: 0,
                        message: format!(
                            "Leyendo origen para SHA-256: {} / {} bytes...",
                            done, total
                        ),
                        timestamp: utc_now_iso(),
                    });
                }
            };
            hash_file_with_resume(
                Path::new(&device.source_path),
                source_bytes,
                initial_state.as_ref(),
                &mut on_checkpoint,
                &mut on_chunk,
                &cancelled,
            )?
        };
        resumed |= result.resumed;
        checkpoint.source_done = true;
        checkpoint.source_hashed = result.hashed_bytes;
        checkpoint.source_sha256 = Some(result.sha256.clone());
        checkpoint.updated_at = utc_now_iso();
        save_checkpoint(&checkpoint_file, &checkpoint)?;
        result
    };

    let image_sha256 = image_result.sha256;
    let source_sha256 = source_result.sha256;
    let sizes_match = image_bytes == source_bytes;
    let image_complete = image_result.hashed_bytes == image_bytes;
    let source_complete = source_result.hashed_bytes == source_bytes;
    let intact = sizes_match && image_complete && source_complete && image_sha256 == source_sha256;

    let status = if intact {
        AuditStatus::Ok
    } else {
        AuditStatus::Warn
    };
    let detail = if intact {
        format!(
            "Integridad completa verificada: clon y origen son idénticos ({} bytes, SHA-256 {}...).{}",
            image_bytes,
            &image_sha256[..16.min(image_sha256.len())],
            if resumed { " Reanudado desde checkpoint." } else { "" }
        )
    } else if !sizes_match {
        format!(
            "Tamaño distinto: clon {} bytes, origen {} bytes. La imagen no cubre el origen completo.",
            image_bytes, source_bytes
        )
    } else if !source_complete {
        format!(
            "El origen terminó antes de lo esperado: {} de {} bytes. No se puede afirmar integridad.",
            source_result.hashed_bytes, source_bytes
        )
    } else if !image_complete {
        format!(
            "El clon terminó antes de lo esperado: {} de {} bytes. No se puede afirmar integridad.",
            image_result.hashed_bytes, image_bytes
        )
    } else {
        format!(
            "Desajuste de SHA-256 completo: origen {}..., clon {}...",
            &source_sha256[..12.min(source_sha256.len())],
            &image_sha256[..12.min(image_sha256.len())]
        )
    };

    on_progress(EngineProgressEvent {
        operation_id: format!("verify-full-{session_id}"),
        session_id: session_id.to_string(),
        level: 2,
        stage: "VERIFY_DONE".to_string(),
        percent: 100,
        bytes_processed: image_bytes.saturating_add(source_bytes),
        current_lba: 0,
        message: if intact {
            "Verificación completa: clon y origen coinciden.".to_string()
        } else {
            "Verificación completa: el clon NO coincide con el origen.".to_string()
        },
        timestamp: verified_at.clone(),
    });

    Ok(json!({
        "mode": "full",
        "hashKind": "sha256",
        "clonePresent": true,
        "initialSha256": source_sha256,
        "currentSha256": image_sha256,
        "sourceSha256": source_sha256,
        "imageSha256": image_sha256,
        "intact": intact,
        "partial": false,
        "sizesMatch": sizes_match,
        "imageBytes": image_bytes,
        "sourceBytes": source_bytes,
        "imageComplete": image_complete,
        "sourceComplete": source_complete,
        "hashedBytes": image_bytes.saturating_add(source_bytes),
        "totalBytes": image_bytes.saturating_add(source_bytes),
        "resumed": resumed,
        "verifiedAt": verified_at,
        "auditLogs": [{
            "sessionId": session_id,
            "timestamp": verified_at,
            "level": 2,
            "operation": "VERIFY_FULL_INTEGRITY",
            "targetDevice": device.display_name,
            "offsetLba": 0,
            "lengthBytes": image_bytes.saturating_add(source_bytes),
            "status": status,
            "detail": detail,
        }],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("zainder-integrity-{}-{name}", std::process::id()))
    }

    #[test]
    fn hash_file_resumes_from_aligned_prefix() {
        let path = temp_path("resume.bin");
        let data: Vec<u8> = (0..(3 * 1024 * 1024 + 123))
            .map(|i| (i % 251) as u8)
            .collect();
        std::fs::write(&path, &data).expect("write temp file");

        let split = 1024 * 1024; // múltiplo de 64
        let mut prefix = ResumableSha256::new();
        prefix.update(&data[..split]);
        let state = prefix.checkpoint().expect("checkpoint alineado");

        let result = hash_file_with_resume(
            &path,
            data.len() as u64,
            Some(&state),
            |_, _| Ok(()),
            |_, _| {},
            &|| false,
        )
        .expect("hash reanudado");
        let _ = std::fs::remove_file(&path);

        assert!(result.resumed);
        assert_eq!(result.hashed_bytes, data.len() as u64);
        assert_eq!(result.sha256, hex::encode(Sha256::digest(&data)));
    }

    #[test]
    fn hash_file_aborts_on_cancellation() {
        let path = temp_path("cancel.bin");
        std::fs::write(&path, vec![0u8; 1024]).expect("write temp file");
        let err = hash_file_with_resume(&path, 1024, None, |_, _| Ok(()), |_, _| {}, &|| true)
            .expect_err("debe cancelarse");
        let _ = std::fs::remove_file(&path);
        assert_eq!(err.code, EngineErrorCode::CANCELLED);
    }

    #[test]
    fn checkpoint_rejects_different_image_size_or_mtime() {
        let identity = CheckpointIdentity {
            fingerprint: "fp",
            source_path: "src",
            source_bytes: 100,
            image_path: "img",
            image_bytes: 100,
            image_mtime_ms: Some(10),
            source_mtime_ms: None,
        };
        let checkpoint = HashCheckpoint::new(&identity);
        assert!(checkpoint.matches(&identity));

        let changed_size = CheckpointIdentity {
            image_bytes: 101,
            ..identity
        };
        assert!(!checkpoint.matches(&changed_size));

        let changed_mtime = CheckpointIdentity {
            image_mtime_ms: Some(11),
            ..changed_size
        };
        // `changed_size` ya no coincide por tamaño; comprueba mtime por separado.
        let same_size_new_mtime = CheckpointIdentity {
            image_bytes: 100,
            image_mtime_ms: Some(11),
            ..identity
        };
        assert!(!checkpoint.matches(&same_size_new_mtime));
        assert!(!checkpoint.matches(&changed_mtime));
    }
}
