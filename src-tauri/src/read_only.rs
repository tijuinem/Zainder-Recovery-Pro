//! Puerto de server/engine/readOnlyDevice.ts — dispositivo de bloque estrictamente
//! de solo lectura (imágenes .img y dispositivos \\.\PhysicalDriveN / \\.\C:).
//!
//! Paridad 1:1 con el TS: mismos códigos de error, mismos textos al usuario en
//! español, mismos topes (16 MiB por lectura, 4096 sectores, hexdump de 1..4).

use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use crate::contract::{AuditLogEntry, AuditStatus, EngineErrorCode, HexLine, SectorHexDump};
use crate::error::{EngineError, EngineResult};
use crate::util::utc_now_iso;

/// Tope por lectura individual (16 MiB, igual que el TS).
const MAX_READ_CHUNK: u64 = 16 * 1024 * 1024;
/// Tope de sectores por `read_sectors` (igual que el TS).
const MAX_SECTORS_PER_READ: u32 = 4096;
/// Umbral de vuelco del auditSink a la base de datos (semántica "periódica").
const AUDIT_FLUSH_THRESHOLD: usize = 32;

#[derive(Debug, Clone)]
pub struct OpenOptions {
    pub sector_size: Option<u64>,
    pub known_size_bytes: Option<u64>,
    pub session_id: String,
    pub target_label: String,
    /// true → el propio dispositivo vuelca periódicamente el auditSink a la DB
    /// vía crate::db (equivalente a que el llamador pase auditSink y llame a
    /// appendAuditLogs en el TS).
    pub audit_sink_to_db: bool,
}

pub struct ReadOnlyBlockDevice {
    /// None una vez cerrado (equivalente al flag closed + fd del TS).
    file: Option<File>,
    /// Ruta resuelta del origen (paridad con `ReadOnlyBlockDevice.filePath` del TS).
    #[allow(dead_code)]
    pub file_path: String,
    pub size_bytes: u64,
    pub sector_size: u64,
    pub total_sectors: u64,
    session_id: String,
    target_label: String,
    audit_sink: Vec<AuditLogEntry>,
    audit_sink_to_db: bool,
    closed: bool,
}

impl ReadOnlyBlockDevice {
    /// Equivalente a `ReadOnlyBlockDevice.open(filePath, options)`.
    ///
    /// - Valida exists → DEVICE_NOT_FOUND (`Dispositivo o imagen no encontrada: {ruta}`).
    /// - Valida archivo regular o block device → DEVICE_NOT_FOUND
    ///   (`La ruta no corresponde a un dispositivo o imagen legible.`).
    /// - Apertura estricta solo lectura ('r' → O_RDONLY, nunca r+/w/a).
    /// - sectorSize: `options.sectorSize >= 512 ? sectorSize : 512`; si no se
    ///   especifica y el origen es un block device \\.\... se usa el sector
    ///   físico informado por el SO (>= 512).
    /// - Tamaño: stat.size; en block devices con stat.size == 0 se consulta el
    ///   tamaño real vía IOCTL del SO; si sigue en 0 → knownSizeBytes (>= 0).
    pub fn open(file_path: &str, opts: &OpenOptions) -> EngineResult<Self> {
        let resolved = resolve_path(file_path);
        let resolved_str = resolved.to_string_lossy().into_owned();
        // En Windows `exists()`/`metadata()` no funcionan con rutas de
        // dispositivo (\\.\PhysicalDriveN, \\.\C:): GetFileAttributesEx
        // devuelve ERROR_INVALID_FUNCTION. Se omite la comprobación previa y se
        // deja que CreateFile (File::open) valide el acceso.
        let is_windows_device = path_is_windows_block_device(&resolved_str);
        if !is_windows_device && !resolved.exists() {
            return Err(EngineError::device_not_found(format!(
                "Dispositivo o imagen no encontrada: {resolved_str}"
            )));
        }
        let meta = if is_windows_device {
            None
        } else {
            Some(std::fs::metadata(&resolved)?)
        };
        let is_block =
            is_windows_device || meta.as_ref().map(meta_is_block_device).unwrap_or(false);
        if let Some(meta) = meta.as_ref() {
            if !meta.is_file() && !is_block {
                return Err(EngineError::device_not_found(
                    "La ruta no corresponde a un dispositivo o imagen legible.",
                ));
            }
        }

        // Open estrictamente read-only ('r' -> O_RDONLY). Nunca 'r+', 'w' o 'a'.
        let file = File::open(&resolved)?;

        // Detección de tamaño: igual que el TS, con sondeo IOCTL para block
        // devices que reportan stat.size == 0 (\\.\PhysicalDriveN, \\.\C:).
        let mut stat_size = meta.as_ref().map(|m| m.len()).unwrap_or(0);
        let mut probed_bps: Option<u64> = None;
        if stat_size == 0 {
            #[cfg(windows)]
            if let Some((len, bps)) = win_probe::probe_device(&file) {
                stat_size = len;
                probed_bps = bps;
            }
        }
        let effective_size: u64 = if stat_size > 0 {
            stat_size
        } else {
            opts.known_size_bytes.unwrap_or(0)
        };

        let sector_size: u64 = effective_sector_size(opts.sector_size, probed_bps);

        let mut device = Self {
            file: Some(file),
            file_path: resolved_str,
            size_bytes: effective_size,
            sector_size,
            total_sectors: effective_size / sector_size,
            session_id: opts.session_id.clone(),
            target_label: opts.target_label.clone(),
            audit_sink: Vec::new(),
            audit_sink_to_db: opts.audit_sink_to_db,
            closed: false,
        };
        device.record_audit(
            0,
            "OPEN_READ_ONLY",
            0,
            0,
            AuditStatus::Ok,
            &format!(
                "Apertura estricta en modo O_RDONLY ({} bytes, sector {}B{}).",
                device.size_bytes,
                device.sector_size,
                if is_block { ", bloque directo OS" } else { "" }
            ),
        );
        Ok(device)
    }

    /// Equivalente a `writeAt()`: siempre bloquea y registra en auditoría.
    #[allow(dead_code)] // firma del SPEC (writeAt); se mantiene como salvaguarda
    pub fn write_at(&mut self) -> EngineResult<()> {
        self.record_audit(
            1,
            "WRITE_BLOCKED",
            0,
            0,
            AuditStatus::Blocked,
            "Intento de escritura bloqueado por política de solo lectura.",
        );
        Err(EngineError::new(
            EngineErrorCode::READ_ONLY_VIOLATION,
            "Operación de escritura bloqueada: el dispositivo origen es estrictamente de solo lectura.",
            true,
        ))
    }

    /// Firma del SPEC: lee hasta `buf.len()` bytes en `offset` y devuelve los
    /// bytes realmente leídos. Equivale a `readAt(offset, length, 'READ_BLOCK', 1)`.
    #[allow(dead_code)] // firma del SPEC; los parsers usan *labeled para auditoría
    pub fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> EngineResult<usize> {
        if self.closed {
            return Err(EngineError::internal(
                "El descriptor de dispositivo ya fue cerrado.",
            ));
        }
        if buf.is_empty() {
            return Ok(0);
        }
        let data = self.read_at_internal(offset, buf.len() as u64, "READ_BLOCK", 1)?;
        let n = data.len().min(buf.len());
        buf[..n].copy_from_slice(&data[..n]);
        Ok(n)
    }

    /// Firma del SPEC: lee `sector_count` sectores desde `start_lba`.
    /// Equivale a `readSectors(lba, count, 'READ_SECTORS', 1)`, clamped a 4096.
    #[allow(dead_code)] // firma del SPEC; los parsers usan *labeled para auditoría
    pub fn read_sectors(&mut self, start_lba: u64, sector_count: u32) -> EngineResult<Vec<u8>> {
        self.read_sectors_labeled(start_lba, sector_count, "READ_SECTORS", 1)
    }

    /// Equivalente 1:1 a `readAt(offset, length, operationLabel = 'READ_BLOCK', level = 1)`.
    pub fn read_bytes_labeled(
        &mut self,
        offset: u64,
        length: u64,
        operation_label: &str,
        level: i64,
    ) -> EngineResult<Vec<u8>> {
        self.read_at_internal(offset, length, operation_label, level)
    }

    /// Equivalente 1:1 a `readSectors(lba, count, operationLabel = 'READ_SECTORS', level = 1)`.
    pub fn read_sectors_labeled(
        &mut self,
        lba: u64,
        count: u32,
        operation_label: &str,
        level: i64,
    ) -> EngineResult<Vec<u8>> {
        // En el TS: lba/count enteros, count > 0 → si no, Buffer vacío.
        if count == 0 {
            return Ok(Vec::new());
        }
        let clamped_count = count.min(MAX_SECTORS_PER_READ);
        let offset = lba.saturating_mul(self.sector_size);
        self.read_at_internal(
            offset,
            u64::from(clamped_count) * self.sector_size,
            operation_label,
            level,
        )
    }

    /// Equivalente 1:1 a `readSectorHexDump(lba, sectorCount = 1)`.
    pub fn read_sector_hex_dump(
        &mut self,
        lba: u64,
        sector_count: u32,
    ) -> EngineResult<SectorHexDump> {
        let safe_count = sector_count.clamp(1, 4);
        let byte_offset = lba.saturating_mul(self.sector_size);
        let buf = self.read_sectors_labeled(lba, safe_count, "INSPECT_SECTOR_HEX", 1)?;
        let mut hex_lines: Vec<HexLine> = Vec::new();

        let mut i = 0usize;
        while i < buf.len() {
            let end = (i + 16).min(buf.len());
            let chunk = &buf[i..end];
            // (byteOffset + i).toString(16).toUpperCase().padStart(8, '0')
            let offset_hex = format!("{:08X}", byte_offset + i as u64);
            // bytes hex en mayúsculas, separados por espacio, padEnd(47).
            let joined = chunk
                .iter()
                .map(|b| format!("{:02X}", b))
                .collect::<Vec<_>>()
                .join(" ");
            let bytes_hex = format!("{:<47}", joined);
            let ascii: String = chunk
                .iter()
                .map(|b| {
                    if (0x20..=0x7e).contains(b) {
                        *b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            hex_lines.push(HexLine {
                offset_hex,
                bytes_hex,
                ascii,
            });
            i += 16;
        }

        let mut detected_signatures: Vec<String> = Vec::new();
        if buf.len() >= 512 && u16::from_le_bytes([buf[510], buf[511]]) == 0xaa55 {
            detected_signatures.push("0x55AA Boot/MBR Signature".to_string());
        }
        if buf.len() >= 8 && &buf[0..8] == b"EFI PART" {
            detected_signatures.push("GPT Header (EFI PART)".to_string());
        }
        if buf.len() >= 11 && &buf[3..11] == b"NTFS    " {
            detected_signatures.push("NTFS Volume Boot Record".to_string());
        }
        if buf.len() >= 11 && &buf[3..11] == b"-FVE-FS-" {
            detected_signatures.push("BitLocker FVE Volume Header".to_string());
        }
        if buf.len() >= 11 && &buf[3..11] == b"EXFAT   " {
            detected_signatures.push("exFAT Volume Boot Record".to_string());
        }
        if buf.len() >= 90 && &buf[82..90] == b"FAT32   " {
            detected_signatures.push("FAT32 Boot Sector".to_string());
        }
        if buf.len() >= 4 && &buf[0..4] == b"FILE" {
            detected_signatures.push("NTFS MFT Record (FILE)".to_string());
        }

        Ok(SectorHexDump {
            lba,
            sector_size: self.sector_size,
            byte_offset,
            bytes_read: buf.len() as u64,
            hex_lines,
            detected_signatures,
        })
    }

    /// Núcleo de `readAt` del TS (mismas validaciones, auditoría y topes).
    fn read_at_internal(
        &mut self,
        offset: u64,
        length: u64,
        operation_label: &str,
        level: i64,
    ) -> EngineResult<Vec<u8>> {
        if self.closed {
            return Err(EngineError::internal(
                "El descriptor de dispositivo ya fue cerrado.",
            ));
        }
        // (El check de Number.isFinite / negativo del TS no aplica: u64.)
        if length == 0 {
            return Ok(Vec::new());
        }
        if offset >= self.size_bytes {
            self.record_audit(
                level,
                operation_label,
                offset / self.sector_size,
                length,
                AuditStatus::Warn,
                &format!(
                    "Lectura fuera de límite del dispositivo (offset={} >= size={}).",
                    offset, self.size_bytes
                ),
            );
            return Ok(Vec::new());
        }

        let max_readable = length.min(self.size_bytes - offset).min(MAX_READ_CHUNK) as usize;
        let mut buffer = vec![0u8; max_readable];
        let mut total_read = 0usize;
        {
            let fd = match self.file.as_mut() {
                Some(f) => f,
                None => {
                    return Err(EngineError::internal(
                        "El descriptor de dispositivo ya fue cerrado.",
                    ))
                }
            };
            while total_read < max_readable {
                fd.seek(SeekFrom::Start(offset + total_read as u64))?;
                let n = fd.read(&mut buffer[total_read..])?;
                if n == 0 {
                    break;
                }
                total_read += n;
            }
        }

        buffer.truncate(total_read);
        let lba = offset / self.sector_size;
        self.record_audit(
            level,
            operation_label,
            lba,
            buffer.len() as u64,
            AuditStatus::Ok,
            &format!("Lectura segura LBA {} ({} bytes).", lba, buffer.len()),
        );
        Ok(buffer)
    }

    /// Equivalente 1:1 a `recordAudit(level, operation, offsetLba, lengthBytes, status, detail)`.
    pub fn record_audit(
        &mut self,
        level: i64,
        operation: &str,
        offset_lba: u64,
        length_bytes: u64,
        status: AuditStatus,
        detail: &str,
    ) {
        self.audit_sink.push(AuditLogEntry {
            id: None,
            session_id: self.session_id.clone(),
            timestamp: utc_now_iso(),
            level,
            operation: operation.to_string(),
            target_device: self.target_label.clone(),
            offset_lba,
            length_bytes,
            status,
            detail: detail.to_string(),
        });
        // Vuelco periódico a la DB cuando audit_sink_to_db está activo.
        self.flush_audit_to_db(false);
    }

    /// Equivalente 1:1 a `drainAuditLogs()` (vacía y devuelve el sink).
    /// Nota: si `audit_sink_to_db` está activo, los registros ya se han ido
    /// volcando a la DB (el llamador los usa solo para respuesta/SSE).
    pub fn drain_audit_logs(&mut self) -> Vec<AuditLogEntry> {
        std::mem::take(&mut self.audit_sink)
    }

    /// Equivalente 1:1 a `close()` (idempotente).
    pub fn close(&mut self) {
        if !self.closed {
            self.flush_audit_to_db(true);
            self.file = None; // cierra el fd
            self.closed = true;
        }
    }

    /// Paridad con `isClosed()` del TS.
    #[allow(dead_code)]
    pub fn is_closed(&self) -> bool {
        self.closed
    }

    /// Apila el auditSink a la DB vía crate::db::append_audit_logs (best-effort,
    /// como la persistencia del TS; si falla, los registros vuelven al sink).
    fn flush_audit_to_db(&mut self, force: bool) {
        if !self.audit_sink_to_db || self.audit_sink.is_empty() {
            return;
        }
        if !force && self.audit_sink.len() < AUDIT_FLUSH_THRESHOLD {
            return;
        }
        let entries = std::mem::take(&mut self.audit_sink);
        let result = (|| -> EngineResult<()> {
            let conn = crate::db::get_db(None)?;
            crate::db::append_audit_logs(&conn, entries.clone())?;
            Ok(())
        })();
        if result.is_err() {
            // Best-effort: reintento en el siguiente vuelco, sin perder entradas.
            self.audit_sink.splice(0..0, entries);
        }
    }
}

/// Equivalente 1:1 a `computeFileSha256(filePath)`.
pub fn compute_file_sha256(file_path: &str) -> EngineResult<String> {
    // Validación de apertura solo-lectura (el openSync('r') del TS equivale a esto).
    if File::open(file_path).is_err() {
        return Err(EngineError::from(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            format!("No se pudo abrir el archivo para calcular SHA-256: {file_path}"),
        )));
    }
    Ok(crate::util::sha256_file(Path::new(file_path))?)
}

/// Tope de la huella base del triaje. El TS hashea el origen completo, lo que
/// en un disco de 2 TB deja la petición bloqueada durante horas; para mantener
/// la app usable se hashean como máximo estos 64 MiB (los orígenes menores se
/// siguen hasheando completos, preservando el comportamiento original).
pub const BASELINE_HASH_LIMIT: u64 = 64 * 1024 * 1024;

/// Huella base del triaje: completa si el origen es pequeño, limitada a
/// `BASELINE_HASH_LIMIT` en caso contrario. `verify_integrity` usa exactamente
/// la misma función para que la comparación siga siendo válida.
pub fn compute_baseline_sha256(file_path: &str, capacity_bytes: u64) -> EngineResult<String> {
    if capacity_bytes > BASELINE_HASH_LIMIT {
        if File::open(file_path).is_err() {
            return Err(EngineError::from(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("No se pudo abrir el archivo para calcular SHA-256: {file_path}"),
            )));
        }
        Ok(crate::util::sha256_file_prefix(
            Path::new(file_path),
            BASELINE_HASH_LIMIT,
        )?)
    } else {
        compute_file_sha256(file_path)
    }
}

/// Equivalente 1:1 a `ensurePathInsideBase(baseDir, candidatePath)`: devuelve la
/// ruta resuelta o BOUNDS_EXCEEDED (`Ruta fuera del directorio permitido.`).
pub fn ensure_path_inside_base(base_dir: &str, candidate_path: &str) -> EngineResult<String> {
    let resolved_base = resolve_path(base_dir);
    let resolved_candidate = resolve_path(candidate_path);
    if !is_same_or_descendant(&resolved_candidate, &resolved_base) {
        return Err(EngineError::bounds_exceeded(
            "Ruta fuera del directorio permitido.",
        ));
    }
    Ok(resolved_candidate.to_string_lossy().into_owned())
}

/// Compara rutas por componentes. En Windows no distingue mayúsculas, igual
/// que el sistema de archivos (`C:\Users\RUNNER~1` y `C:\Users\runneradmin`
/// pueden ser la misma carpeta).
fn is_same_or_descendant(candidate: &Path, base: &Path) -> bool {
    if candidate == base || candidate.starts_with(base) {
        return true;
    }
    #[cfg(windows)]
    {
        let mut candidate_components = candidate.components();
        for base_component in base.components() {
            match candidate_components.next() {
                Some(component)
                    if component
                        .as_os_str()
                        .to_string_lossy()
                        .eq_ignore_ascii_case(&base_component.as_os_str().to_string_lossy()) => {}
                _ => return false,
            }
        }
        true
    }
    #[cfg(not(windows))]
    {
        false
    }
}

// ---------------------------------------------------------------------------
// Helpers de resolución/normalización de rutas (equivalente a path.resolve).
// ---------------------------------------------------------------------------

/// path.resolve(): absoluto + normalizado. Usa canonicalize si la ruta existe;
/// en caso contrario normaliza léxicamente (., .., cwd para relativas) y
/// canonicaliza el ancestro existente más profundo.
fn resolve_path(path: &str) -> PathBuf {
    // Las rutas de dispositivo de Windows (\\.\PhysicalDriveN, \\.\C:) no se
    // pueden canonicalizar ("Función incorrecta") y al normalizarlas por
    // componentes Rust las reconstruye como "\\\\.\\X\\" con barra final, una
    // ruta que ya no se puede abrir. Se conservan exactamente como vienen.
    if path.starts_with(r"\\.\") {
        return PathBuf::from(path);
    }
    let p = Path::new(path);
    if let Ok(c) = std::fs::canonicalize(p) {
        return strip_verbatim(c);
    }
    let absolute: PathBuf = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir()
            .unwrap_or_else(|_| PathBuf::from("."))
            .join(p)
    };
    let normalized = normalize_lexical(&absolute);
    canonicalize_existing_ancestor(&normalized)
}

/// Canonicaliza el ancestro existente más profundo y vuelve a añadir el resto
/// de componentes. Así una ruta todavía inexistente bajo una base existente
/// comparte la grafía canónica de la base (en Windows, el nombre largo en
/// lugar del nombre corto 8.3) y la comprobación de contención no falla por
/// una diferencia de grafía.
fn canonicalize_existing_ancestor(path: &Path) -> PathBuf {
    let mut current = path;
    let mut suffix: Vec<&std::ffi::OsStr> = Vec::new();
    loop {
        if let Ok(canonical) = std::fs::canonicalize(current) {
            let mut out = strip_verbatim(canonical);
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name);
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

/// Colapsa `.` / `..` sin tocar el sistema de archivos.
fn normalize_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    if out.as_os_str().is_empty() {
        out.push("/");
    }
    out
}

/// Quita el prefijo \\?\ (extended-length) que añade canonicalize en Windows.
fn strip_verbatim(path: PathBuf) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.as_os_str().to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{rest}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(rest);
        }
        path
    }
    #[cfg(not(windows))]
    {
        path
    }
}

/// Equivalente a `path.startsWith('\\\\.\\')` (dispositivo directo del SO).
fn path_is_windows_block_device(path: &str) -> bool {
    #[cfg(windows)]
    {
        path.starts_with(r"\\.\")
    }
    #[cfg(not(windows))]
    {
        let _ = path;
        false
    }
}

/// Tamaño de sector lógico con el que trabajará el descriptor.
///
/// Un valor explícito >= 512 manda (imágenes y llamadores que ya consultaron
/// la geometría). Si no, se usa el informado por el SO; cualquier valor menor
/// que 512 (o desconocido) cae en 512, el mínimo histórico del contrato.
fn effective_sector_size(requested: Option<u64>, reported: Option<u64>) -> u64 {
    match requested {
        Some(size) if size >= 512 => size,
        _ => reported.filter(|size| *size >= 512).unwrap_or(512),
    }
}

/// Rasgos del almacenamiento obtenidos con una sola apertura del dispositivo.
///
/// `incurs_seek_penalty` es el dato que Windows usa internamente para
/// distinguir HDD de SSD: `Some(true)` = HDD (busca pistas), `Some(false)` =
/// SSD/NVMe, `None` = el controlador no respondió a la consulta.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StorageTraits {
    /// Bytes por sector lógico informados por el SO, si respondió.
    pub sector_size: Option<u64>,
    /// `Some(true)` = incurre en penalización de búsqueda (HDD).
    pub incurs_seek_penalty: Option<bool>,
}

/// Consulta los rasgos del almacenamiento (sector lógico y seek penalty) con
/// una única apertura. Best-effort: si el dispositivo no se puede abrir o el
/// IOCTL no responde, el campo correspondiente queda en `None`.
#[cfg(windows)]
pub fn probe_storage_traits(file_path: &str) -> StorageTraits {
    match File::open(file_path) {
        Ok(file) => win_probe::probe_storage_traits(&file),
        Err(_) => StorageTraits::default(),
    }
}

#[cfg(not(windows))]
pub fn probe_storage_traits(_file_path: &str) -> StorageTraits {
    StorageTraits::default()
}

/// Consulta el tamaño de sector lógico real de un dispositivo o volumen.
///
/// Windows devuelve 4096 en unidades 4Kn (y 512 en las 512e habituales). La
/// enumeración lo usa para no asumir 512 en todos los discos, lo que
/// desalinearía GPT/NTFS y los mapas de imagen. Best-effort: si el dispositivo
/// no se puede abrir o no responde a la geometría, devuelve `None`.
#[cfg(windows)]
#[allow(dead_code)] // helper público para llamadores que solo necesitan el sector
pub fn probe_sector_size(file_path: &str) -> Option<u64> {
    probe_storage_traits(file_path).sector_size
}

#[cfg(not(windows))]
#[allow(dead_code)] // helper público para llamadores que solo necesitan el sector
pub fn probe_sector_size(_file_path: &str) -> Option<u64> {
    None
}

/// Equivalente razonable a `stat.isBlockDevice()` del TS (Node).
fn meta_is_block_device(meta: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        meta.file_type().is_block_device()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        false
    }
}

// ---------------------------------------------------------------------------
// Sondeo de tamaño/sector de block devices en Windows vía DeviceIoControl
// (necesario cuando stat.size == 0 para \\.\PhysicalDriveN y \\.\C:).
// Constantes y structs declaradas localmente: el feature Win32_System_Ioctl
// no está disponible en Cargo.toml (regla SPEC: no añadir dependencias).
// ---------------------------------------------------------------------------
#[cfg(windows)]
mod win_probe {
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    /// IOCTL_DISK_GET_LENGTH_INFO
    const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    /// IOCTL_DISK_GET_DRIVE_GEOMETRY
    const IOCTL_DISK_GET_DRIVE_GEOMETRY: u32 = 0x0007_0000;
    /// IOCTL_STORAGE_QUERY_PROPERTY
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
    /// STORAGE_DEVICE_SEEK_PENALTY_PROPERTY (winioctl.h)
    const STORAGE_DEVICE_SEEK_PENALTY_PROPERTY: u32 = 7;
    /// PropertyStandardQuery (winioctl.h)
    const PROPERTY_STANDARD_QUERY: u32 = 0;

    #[repr(C)]
    #[allow(non_snake_case)]
    struct GET_LENGTH_INFORMATION {
        Length: i64,
    }

    #[repr(C)]
    #[allow(non_snake_case)]
    #[allow(dead_code)]
    struct DISK_GEOMETRY {
        Cylinders: i64,
        MediaType: u32,
        TracksPerCylinder: u32,
        SectorsPerTrack: u32,
        BytesPerSector: u32,
    }

    /// STORAGE_PROPERTY_QUERY (winioctl.h). El array de 1 byte completa el
    /// layout de AdditionalParameters; el padding de alineación lo añade Rust.
    #[repr(C)]
    #[allow(non_snake_case)]
    struct STORAGE_PROPERTY_QUERY {
        PropertyId: u32,
        QueryType: u32,
        AdditionalParameters: [u8; 1],
    }

    /// DEVICE_SEEK_PENALTY_DESCRIPTOR (winioctl.h).
    #[repr(C)]
    #[allow(non_snake_case)]
    struct DEVICE_SEEK_PENALTY_DESCRIPTOR {
        Version: u32,
        Size: u32,
        IncursSeekPenalty: u8,
    }

    /// Devuelve (tamaño_total, bytes_por_sector si se pudo obtener geometría).
    pub fn probe_device(file: &File) -> Option<(u64, Option<u64>)> {
        unsafe {
            let handle = file.as_raw_handle() as HANDLE;

            let mut len_info = GET_LENGTH_INFORMATION { Length: 0 };
            let mut returned: u32 = 0;
            let ok_len = DeviceIoControl(
                handle,
                IOCTL_DISK_GET_LENGTH_INFO,
                std::ptr::null(),
                0,
                &mut len_info as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<GET_LENGTH_INFORMATION>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            if ok_len != 0 && len_info.Length > 0 {
                return Some((len_info.Length as u64, probe_bps(handle)));
            }

            // Fallback: geometría del disco (\\.\PhysicalDriveN sin volumen).
            let mut geo = DISK_GEOMETRY {
                Cylinders: 0,
                MediaType: 0,
                TracksPerCylinder: 0,
                SectorsPerTrack: 0,
                BytesPerSector: 0,
            };
            let mut returned: u32 = 0;
            let ok_geo = DeviceIoControl(
                handle,
                IOCTL_DISK_GET_DRIVE_GEOMETRY,
                std::ptr::null(),
                0,
                &mut geo as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<DISK_GEOMETRY>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            if ok_geo != 0 && geo.BytesPerSector > 0 {
                let total = (geo.Cylinders as u64)
                    * (geo.TracksPerCylinder as u64)
                    * (geo.SectorsPerTrack as u64)
                    * (geo.BytesPerSector as u64);
                return Some((total, Some(geo.BytesPerSector as u64)));
            }
            None
        }
    }

    /// Bytes por sector desde IOCTL_DISK_GET_DRIVE_GEOMETRY (opcional).
    fn probe_bps(handle: HANDLE) -> Option<u64> {
        unsafe {
            let mut geo = DISK_GEOMETRY {
                Cylinders: 0,
                MediaType: 0,
                TracksPerCylinder: 0,
                SectorsPerTrack: 0,
                BytesPerSector: 0,
            };
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                handle,
                IOCTL_DISK_GET_DRIVE_GEOMETRY,
                std::ptr::null(),
                0,
                &mut geo as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<DISK_GEOMETRY>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            if ok != 0 && geo.BytesPerSector > 0 {
                Some(geo.BytesPerSector as u64)
            } else {
                None
            }
        }
    }

    /// Consulta `StorageDeviceSeekPenaltyProperty`. Windows devuelve
    /// `IncursSeekPenalty = FALSE` en SSD/NVMe y `TRUE` en HDD. Es el mismo
    /// criterio que usa el propio SO para clasificar el medio, así que no
    /// depende del modelo ni del nombre PNP.
    fn probe_incurs_seek_penalty(handle: HANDLE) -> Option<bool> {
        unsafe {
            let query = STORAGE_PROPERTY_QUERY {
                PropertyId: STORAGE_DEVICE_SEEK_PENALTY_PROPERTY,
                QueryType: PROPERTY_STANDARD_QUERY,
                AdditionalParameters: [0],
            };
            let mut descriptor = DEVICE_SEEK_PENALTY_DESCRIPTOR {
                Version: 0,
                Size: 0,
                IncursSeekPenalty: 0,
            };
            let mut returned: u32 = 0;
            let ok = DeviceIoControl(
                handle,
                IOCTL_STORAGE_QUERY_PROPERTY,
                &query as *const _ as *const std::ffi::c_void,
                std::mem::size_of::<STORAGE_PROPERTY_QUERY>() as u32,
                &mut descriptor as *mut _ as *mut std::ffi::c_void,
                std::mem::size_of::<DEVICE_SEEK_PENALTY_DESCRIPTOR>() as u32,
                &mut returned,
                std::ptr::null_mut(),
            );
            // `IncursSeekPenalty` está en el offset 8: con 9 bytes devueltos ya
            // tenemos el dato, aunque el descriptor completo ocupe 12.
            if ok != 0 && returned as usize >= 9 {
                Some(descriptor.IncursSeekPenalty != 0)
            } else {
                None
            }
        }
    }

    /// Rasgos públicos de la unidad para la enumeración, reutilizando el handle
    /// ya abierto (una sola apertura por dispositivo).
    pub fn probe_storage_traits(file: &File) -> super::StorageTraits {
        let handle = file.as_raw_handle() as HANDLE;
        super::StorageTraits {
            sector_size: probe_bps(handle),
            incurs_seek_penalty: probe_incurs_seek_penalty(handle),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_path_preserves_windows_device_paths() {
        // Regresión: canonicalize falla y normalize_lexical añadía una barra
        // final ("\\\\.\\PhysicalDrive1\\"), con lo que `exists()` daba false
        // y el triaje de discos físicos fallaba.
        assert_eq!(
            resolve_path(r"\\.\PhysicalDrive1"),
            PathBuf::from(r"\\.\PhysicalDrive1")
        );
        assert_eq!(resolve_path(r"\\.\C:"), PathBuf::from(r"\\.\C:"));
    }

    #[test]
    fn ensure_path_inside_base_blocks_traversal_and_siblings() {
        // Base no existente para forzar la normalización léxica (sin tocar FS).
        let base = std::env::temp_dir().join("zainder-base-test");
        let base_s = base.to_string_lossy().to_string();

        let inside = base.join("session-1").join("archivo.bin");
        assert!(ensure_path_inside_base(&base_s, &inside.to_string_lossy()).is_ok());
        assert!(ensure_path_inside_base(&base_s, &base_s).is_ok());

        // `..` que escapa del directorio permitido.
        let traversal = base.join("..").join("evil.bin");
        assert!(
            ensure_path_inside_base(&base_s, &traversal.to_string_lossy()).is_err(),
            "una ruta con .. no debe colarse fuera de la base"
        );

        // Directorio hermano con el mismo prefijo textual no debe aceptarse.
        let sibling = std::env::temp_dir()
            .join("zainder-base-test-evil")
            .join("x.bin");
        assert!(
            ensure_path_inside_base(&base_s, &sibling.to_string_lossy()).is_err(),
            "el prefijo textual no basta: debe ser un descendiente real"
        );
    }

    #[cfg(windows)]
    #[test]
    fn ensure_path_inside_base_accepts_alternative_case_of_existing_base() {
        // Regresión CI: %TEMP% en los runners usa el nombre corto 8.3
        // (RUNNER~1). La base se canonicalizaba al nombre largo, pero el hijo
        // inexistente conservaba la grafía corta y la contención fallaba.
        let base = std::env::temp_dir().join(format!("zainder-case-base-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).expect("crear base temporal");

        let canonical = strip_verbatim(std::fs::canonicalize(&base).expect("canonicalizar"));
        let alternate = canonical.to_string_lossy().to_ascii_lowercase();
        let candidate = Path::new(&alternate).join("imagen_inexistente.img");
        let resolved = ensure_path_inside_base(&alternate, &candidate.to_string_lossy())
            .expect("un hijo inexistente de una base existente debe aceptarse");
        assert!(resolved.ends_with("imagen_inexistente.img"));

        let sibling = format!("{alternate}-evil");
        assert!(
            ensure_path_inside_base(&alternate, &sibling).is_err(),
            "un hermano con prefijo textual no debe aceptarse"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn sector_size_prefers_explicit_then_reported_4k_and_defaults_to_512() {
        // 4Kn real: la geometría del SO informa 4096 y no se fuerza 512.
        assert_eq!(effective_sector_size(None, Some(4096)), 4096);
        // Valor explícito de una imagen/llamador manda.
        assert_eq!(effective_sector_size(Some(4096), Some(512)), 4096);
        assert_eq!(effective_sector_size(Some(512), Some(4096)), 512);
        // Geometrías raras o desconocidas no bajan del mínimo del contrato.
        assert_eq!(effective_sector_size(None, Some(256)), 512);
        assert_eq!(effective_sector_size(None, None), 512);
        assert_eq!(effective_sector_size(Some(0), None), 512);
    }
}
