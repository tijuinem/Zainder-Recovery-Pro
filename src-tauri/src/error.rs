//! Errores del motor (equivalente a ReadOnlyEngineError) y utilidades de error.

use crate::contract::EngineErrorCode;
use serde_json::json;

#[derive(Debug, Clone)]
pub struct EngineError {
    pub code: EngineErrorCode,
    pub message: String,
    pub recoverable: bool,
    pub details: Option<String>,
    /// Código nativo de `std::io::Error` cuando el error vino de una lectura o
    /// escritura. Permite distinguir un sector con CRC de un disco desconectado.
    pub os_error: Option<i32>,
}

pub type EngineResult<T> = Result<T, EngineError>;

impl EngineError {
    pub fn new(code: EngineErrorCode, message: impl Into<String>, recoverable: bool) -> Self {
        Self {
            code,
            message: message.into(),
            recoverable,
            details: None,
            os_error: None,
        }
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(EngineErrorCode::INTERNAL_ERROR, message, true)
    }

    pub fn device_not_found(message: impl Into<String>) -> Self {
        Self::new(EngineErrorCode::DEVICE_NOT_FOUND, message, true)
    }

    pub fn bounds_exceeded(message: impl Into<String>) -> Self {
        Self::new(EngineErrorCode::BOUNDS_EXCEEDED, message, true)
    }

    /// `true` si el sistema operativo informa que el dispositivo ya no está
    /// conectado. En ese caso el imaging debe abortar: continuar rellenando
    /// con ceros produciría una imagen que parece completa pero es falsa.
    pub fn is_device_gone(&self) -> bool {
        matches!(self.os_error, Some(1167) | Some(1617) | Some(483))
    }

    #[allow(dead_code)] // superficie del contrato (ReadOnlyEngineError.corruptStructure)
    pub fn corrupt_structure(message: impl Into<String>) -> Self {
        Self::new(EngineErrorCode::CORRUPT_STRUCTURE, message, true)
    }

    pub fn with_details(mut self, details: impl Into<String>) -> Self {
        self.details = Some(details.into());
        self
    }

    /// Error estándar para devolver en endpoints HTTP (JSON).
    #[allow(dead_code)] // paridad con el helper TS; los handlers arman su JSON aparte
    pub fn to_api_json(&self) -> serde_json::Value {
        json!({
            "code": self.code,
            "message": self.message,
            "recoverable": self.recoverable,
            "details": self.details,
        })
    }
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for EngineError {}

impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> Self {
        let raw = e.raw_os_error();
        // Códigos Win32 (ERROR_*). La clasificación decide si conviene dividir
        // el rango, reintentar o abortar.
        let (code, recoverable, label) = match raw {
            Some(23) => (
                EngineErrorCode::DEVICE_UNSTABLE,
                true,
                "error CRC de sector",
            ),
            Some(1460) | Some(121) => (EngineErrorCode::IO_TIMEOUT, true, "timeout de E/S"),
            // 1117 ERROR_IO_DEVICE y 21 ERROR_NOT_READY suelen ser fallos
            // transitorios del sector/dispositivo: permiten dividir y reintentar.
            Some(1117) | Some(21) | Some(31) => {
                (EngineErrorCode::DEVICE_UNSTABLE, true, "error de E/S")
            }
            // 1167/1617/483: el dispositivo se retiró o falló por completo.
            Some(1167) | Some(1617) | Some(483) => (
                EngineErrorCode::DEVICE_NOT_FOUND,
                false,
                "dispositivo desconectado",
            ),
            _ => (EngineErrorCode::INTERNAL_ERROR, true, "error de E/S"),
        };
        let mut err = EngineError::new(code, format!("{label}: {e}"), recoverable);
        err.os_error = raw;
        err
    }
}

impl From<rusqlite::Error> for EngineError {
    fn from(e: rusqlite::Error) -> Self {
        EngineError::internal(format!("Error de base de datos: {e}"))
    }
}

impl From<serde_json::Error> for EngineError {
    fn from(e: serde_json::Error) -> Self {
        EngineError::internal(format!("Error de JSON: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_device_disconnect_as_fatal() {
        let err = EngineError::from(std::io::Error::from_raw_os_error(1167));
        assert!(err.is_device_gone());
        assert!(!err.recoverable);
        assert_eq!(err.code, EngineErrorCode::DEVICE_NOT_FOUND);
        assert_eq!(err.os_error, Some(1167));
    }

    #[test]
    fn classifies_bad_sectors_as_recoverable() {
        let crc = EngineError::from(std::io::Error::from_raw_os_error(23));
        assert!(!crc.is_device_gone());
        assert!(crc.recoverable);
        assert_eq!(crc.code, EngineErrorCode::DEVICE_UNSTABLE);

        let io = EngineError::from(std::io::Error::from_raw_os_error(1117));
        assert!(!io.is_device_gone());
        assert!(io.recoverable);
    }

    #[test]
    fn classifies_timeouts() {
        let err = EngineError::from(std::io::Error::from_raw_os_error(1460));
        assert_eq!(err.code, EngineErrorCode::IO_TIMEOUT);
        assert!(err.recoverable);
        let sem = EngineError::from(std::io::Error::from_raw_os_error(121));
        assert_eq!(sem.code, EngineErrorCode::IO_TIMEOUT);
    }
}
