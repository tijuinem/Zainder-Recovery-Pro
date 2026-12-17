//! Salud real del disco (SMART / NVMe Health Log / TRIM) y medida de latencia
//! de lectura.
//!
//! Regla de oro: si el sistema no expone datos de salud, el triaje debe decir
//! "desconocida", nunca "sana". Este módulo devuelve `None` cuando no hay
//! evidencia suficiente; el llamador conserva `smart_supported = false`.

use std::time::Instant;

use crate::contract::{RiskLevel, SmartAttribute, SmartTelemetry};
use crate::read_only::ReadOnlyBlockDevice;

#[cfg(windows)]
mod win {
    use std::ffi::c_void;
    use std::fs::File;
    use std::os::windows::io::AsRawHandle;

    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    use crate::contract::{DeviceInterfaceType, SmartTelemetry};

    // Las constantes y estructuras se declaran localmente para no añadir
    // features ni dependencias nuevas. Los layouts son los de winioctl.h.
    const IOCTL_STORAGE_PREDICT_FAILURE: u32 = 2_953_472; // 0x002D1100
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 2_954_240; // 0x002D1400

    const PROPERTY_STANDARD_QUERY: i32 = 0;
    const STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY: i32 = 50;
    const STORAGE_DEVICE_TEMPERATURE_PROPERTY: i32 = 52;
    const STORAGE_DEVICE_TRIM_PROPERTY: i32 = 8;
    const PROTOCOL_TYPE_NVME: i32 = 3;
    const NVME_DATA_TYPE_LOG_PAGE: u32 = 2;
    const NVME_HEALTH_INFO_LOG_PAGE: u32 = 0x02;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StoragePredictFailure {
        predict_failure: u32,
        vendor_specific: [u8; 512],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StoragePropertyQuery {
        property_id: i32,
        query_type: i32,
        // El struct real usa [u8; 1] + padding; [u8; 4] conserva tamaño 12.
        additional_parameters: [u8; 4],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StorageProtocolSpecificData {
        protocol_type: i32,
        data_type: u32,
        protocol_data_request_value: u32,
        protocol_data_request_sub_value: u32,
        protocol_data_offset: u32,
        protocol_data_length: u32,
        fixed_protocol_return_data: u32,
        protocol_data_request_sub_value2: u32,
        protocol_data_request_sub_value3: u32,
        protocol_data_request_sub_value4: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StorageProtocolDataDescriptor {
        version: u32,
        size: u32,
        protocol_specific_data: StorageProtocolSpecificData,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct DeviceTrimDescriptor {
        version: u32,
        size: u32,
        trim_enabled: u8,
        _reserved: [u8; 3],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StorageTemperatureInfo {
        index: u16,
        temperature: i16,
        over_threshold: i16,
        under_threshold: i16,
        over_threshold_changeable: u8,
        under_threshold_changeable: u8,
        event_generated: u8,
        _reserved0: u8,
        _reserved1: u32,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct StorageTemperatureDataDescriptor {
        version: u32,
        size: u32,
        critical_temperature: i16,
        warning_temperature: i16,
        info_count: u16,
        _reserved0: [u8; 2],
        _reserved1: [u32; 2],
        temperature_info: [StorageTemperatureInfo; 1],
    }

    fn open_handle(path: &str) -> Option<File> {
        // En Windows, File::open comparte lectura/escritura y funciona con
        // \\.\PhysicalDriveN y \\.\X: cuando el proceso está elevado.
        File::open(path).ok()
    }

    fn ioctl(
        handle: HANDLE,
        code: u32,
        input: *const c_void,
        input_len: u32,
        output: *mut c_void,
        output_len: u32,
    ) -> Option<u32> {
        let mut returned: u32 = 0;
        let ok = unsafe {
            DeviceIoControl(
                handle,
                code,
                input,
                input_len,
                output,
                output_len,
                &mut returned,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            Some(returned)
        } else {
            None
        }
    }

    fn query_trim(handle: HANDLE) -> Option<bool> {
        let query = StoragePropertyQuery {
            property_id: STORAGE_DEVICE_TRIM_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            additional_parameters: [0; 4],
        };
        let mut out = DeviceTrimDescriptor {
            version: 0,
            size: 0,
            trim_enabled: 0,
            _reserved: [0; 3],
        };
        ioctl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const c_void,
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            &mut out as *mut _ as *mut c_void,
            std::mem::size_of::<DeviceTrimDescriptor>() as u32,
        )?;
        Some(out.trim_enabled != 0)
    }

    fn query_temperature(handle: HANDLE) -> Option<i64> {
        let query = StoragePropertyQuery {
            property_id: STORAGE_DEVICE_TEMPERATURE_PROPERTY,
            query_type: PROPERTY_STANDARD_QUERY,
            additional_parameters: [0; 4],
        };
        let mut out = StorageTemperatureDataDescriptor {
            version: 0,
            size: 0,
            critical_temperature: 0,
            warning_temperature: 0,
            info_count: 0,
            _reserved0: [0; 2],
            _reserved1: [0; 2],
            temperature_info: [StorageTemperatureInfo {
                index: 0,
                temperature: 0,
                over_threshold: 0,
                under_threshold: 0,
                over_threshold_changeable: 0,
                under_threshold_changeable: 0,
                event_generated: 0,
                _reserved0: 0,
                _reserved1: 0,
            }],
        };
        ioctl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            &query as *const _ as *const c_void,
            std::mem::size_of::<StoragePropertyQuery>() as u32,
            &mut out as *mut _ as *mut c_void,
            std::mem::size_of::<StorageTemperatureDataDescriptor>() as u32,
        )?;
        if out.info_count == 0 {
            return None;
        }
        let temperature = out.temperature_info[0].temperature;
        if (-40..=150).contains(&temperature) {
            Some(temperature as i64)
        } else {
            None
        }
    }

    fn query_ata(handle: HANDLE) -> Option<SmartTelemetry> {
        let mut out = StoragePredictFailure {
            predict_failure: 0,
            vendor_specific: [0; 512],
        };
        let returned = ioctl(
            handle,
            IOCTL_STORAGE_PREDICT_FAILURE,
            std::ptr::null(),
            0,
            &mut out as *mut _ as *mut c_void,
            std::mem::size_of::<StoragePredictFailure>() as u32,
        )?;
        if (returned as usize) < std::mem::size_of::<StoragePredictFailure>() {
            return None;
        }

        let attributes = super::parse_ata_smart(&out.vendor_specific);
        // Sin una página SMART válida no hay evidencia fiable: ni siquiera un
        // `PredictFailure` aislado basta, porque el búfer puede ser basura
        // (p. ej. si el IOCTL se aplica a un NVMe). Mejor "desconocido".
        super::ata_telemetry_from_attributes(attributes, out.predict_failure != 0)
    }

    /// Construye el búfer de entrada de `IOCTL_STORAGE_QUERY_PROPERTY` para el
    /// Health Log de NVMe. Aislado para poder probar el layout sin hardware.
    pub(super) fn nvme_health_query_buffer() -> [u8; NvmeQuery::SIZE] {
        let mut input = [0u8; NvmeQuery::SIZE];
        input[0..4].copy_from_slice(&STORAGE_DEVICE_PROTOCOL_SPECIFIC_PROPERTY.to_le_bytes());
        input[4..8].copy_from_slice(&PROPERTY_STANDARD_QUERY.to_le_bytes());
        let spec = StorageProtocolSpecificData {
            protocol_type: PROTOCOL_TYPE_NVME,
            data_type: NVME_DATA_TYPE_LOG_PAGE,
            protocol_data_request_value: NVME_HEALTH_INFO_LOG_PAGE,
            protocol_data_request_sub_value: 0,
            // Relativo al inicio de STORAGE_PROTOCOL_SPECIFIC_DATA. El log
            // page se coloca justo después del struct (en la salida lo
            // devuelve el controlador en la misma posición).
            protocol_data_offset: NvmeQuery::SPEC_SIZE as u32,
            protocol_data_length: NvmeQuery::LOG_SIZE as u32,
            fixed_protocol_return_data: 0,
            protocol_data_request_sub_value2: 0,
            protocol_data_request_sub_value3: 0,
            protocol_data_request_sub_value4: 0,
        };
        unsafe {
            std::ptr::write(
                input.as_mut_ptr().add(NvmeQuery::SPEC_OFFSET) as *mut StorageProtocolSpecificData,
                spec,
            );
        }
        input
    }

    struct NvmeQuery;

    impl NvmeQuery {
        const SPEC_OFFSET: usize =
            std::mem::offset_of!(StoragePropertyQuery, additional_parameters);
        const SPEC_SIZE: usize = std::mem::size_of::<StorageProtocolSpecificData>();
        const LOG_SIZE: usize = 512;
        // Longitud canónica del búfer de entrada: el struct de consulta
        // completo (12 bytes, con su padding) más el struct específico.
        const SIZE: usize = std::mem::size_of::<StoragePropertyQuery>() + Self::SPEC_SIZE;
    }

    fn query_nvme(handle: HANDLE) -> Option<SmartTelemetry> {
        let input = nvme_health_query_buffer();

        let mut out = [0u8; 4096];
        let returned = ioctl(
            handle,
            IOCTL_STORAGE_QUERY_PROPERTY,
            input.as_ptr() as *const c_void,
            input.len() as u32,
            out.as_mut_ptr() as *mut c_void,
            out.len() as u32,
        )?;
        let returned = returned as usize;
        if returned < std::mem::size_of::<StorageProtocolDataDescriptor>() {
            return None;
        }

        let descriptor = unsafe {
            std::ptr::read_unaligned(out.as_ptr() as *const StorageProtocolDataDescriptor)
        };
        let data_offset =
            std::mem::offset_of!(StorageProtocolDataDescriptor, protocol_specific_data)
                + descriptor.protocol_specific_data.protocol_data_offset as usize;
        let data_len = descriptor.protocol_specific_data.protocol_data_length as usize;
        if data_len == 0 || data_offset.saturating_add(data_len) > returned {
            return None;
        }
        super::parse_nvme_health_log(&out[data_offset..data_offset + data_len])
    }

    pub fn query_device_health(
        source_path: &str,
        interface_type: &DeviceInterfaceType,
    ) -> Option<SmartTelemetry> {
        if !source_path.starts_with(r"\\.\") {
            return None;
        }
        let file = open_handle(source_path)?;
        let handle = file.as_raw_handle() as HANDLE;

        let is_nvme = matches!(interface_type, DeviceInterfaceType::Nvme);
        let mut telemetry = if is_nvme {
            query_nvme(handle).or_else(|| query_ata(handle))
        } else {
            query_ata(handle).or_else(|| query_nvme(handle))
        }?;

        if telemetry.temperature_c.is_none() {
            telemetry.temperature_c = query_temperature(handle);
        }
        telemetry.trim_enabled_likely = query_trim(handle)
            .unwrap_or(is_nvme || matches!(interface_type, DeviceInterfaceType::SataSsd));
        Some(telemetry)
    }
}

#[cfg(not(windows))]
pub fn query_device_health(
    _source_path: &str,
    _interface_type: &crate::contract::DeviceInterfaceType,
) -> Option<SmartTelemetry> {
    None
}

#[cfg(windows)]
pub use win::query_device_health;

/// Decodifica la tabla SMART de 512 bytes devuelta por
/// IOCTL_STORAGE_PREDICT_FAILURE (formato ATA SMART READ DATA).
///
/// `IOCTL_STORAGE_PREDICT_FAILURE` no garantiza que `VendorSpecific` sea una
/// página SMART válida (p. ej. en NVMe devuelve basura). Antes de interpretar
/// nada se comprueba la revisión y la suma de comprobación; si no cuadran, se
/// devuelve vacío para que el llamador informe "salud desconocida" en vez de
/// inventar valores.
fn parse_ata_smart(data: &[u8]) -> Vec<SmartAttribute> {
    if !ata_smart_page_is_valid(data) {
        return Vec::new();
    }
    let mut attributes = Vec::new();
    let mut seen_ids = [false; 256];
    for index in 0..30 {
        let offset = 2 + index * 12;
        if offset + 12 > data.len() {
            break;
        }
        let id = data[offset] as i64;
        if id == 0 || seen_ids[id as usize] {
            continue;
        }
        seen_ids[id as usize] = true;
        let normalized = data[offset + 3] as i64;
        let mut raw = read_u48_le(&data[offset + 5..offset + 11]);
        // En los atributos de temperatura (190/194) el valor de 48 bits
        // empaqueta mínimo/máximo/actual; el valor actual es el byte bajo.
        // Interpretar los 48 bits completos produce cifras absurdas.
        if id == 190 || id == 194 {
            raw &= 0xFF;
        }
        let (name, unit, status) = ata_attribute_meta(id, raw, normalized);
        attributes.push(SmartAttribute {
            id,
            name,
            raw_value: raw as f64,
            normalized,
            threshold: 0,
            status,
            unit,
        });
    }
    attributes
}

/// Construye la telemetría ATA a partir de atributos ya decodificados. Se
/// comparte entre el IOCTL nativo y `smartctl` para que ambos caminos apliquen
/// los mismos umbrales. `mechanical_symptoms` refleja la señal de parada más
/// fuerte que expone la fuente (`PredictFailure` o `smart_status.passed=false`).
#[cfg(any(windows, test))]
fn ata_telemetry_from_attributes(
    attributes: Vec<SmartAttribute>,
    mechanical_symptoms: bool,
) -> Option<SmartTelemetry> {
    if attributes.is_empty() {
        return None;
    }
    let temperature = attribute_raw(&attributes, 194)
        .or_else(|| attribute_raw(&attributes, 190))
        .filter(|value| *value <= 150)
        .map(|value| value as i64);
    let power_on_hours = attribute_raw(&attributes, 9)
        .filter(|value| *value <= 5_000_000)
        .map(|value| value as i64);
    let reallocated_sectors = attribute_raw(&attributes, 5).map(|v| v as i64).unwrap_or(0);
    let pending_sectors = attribute_raw(&attributes, 197)
        .map(|v| v as i64)
        .unwrap_or(0);
    let uncorrectable_sectors = attribute_raw(&attributes, 198)
        .map(|v| v as i64)
        .unwrap_or(0);

    Some(SmartTelemetry {
        smart_supported: true,
        temperature_c: temperature,
        power_on_hours,
        reallocated_sectors,
        pending_sectors,
        uncorrectable_sectors,
        read_latency_ms_p95: 0.0,
        io_timeouts_observed: 0,
        trim_enabled_likely: false, // se completa en query_device_health
        mechanical_symptoms,
        attributes,
    })
}

/// Valida una página SMART ATA: revisión documentada y checksum de 512 bytes.
fn ata_smart_page_is_valid(data: &[u8]) -> bool {
    if data.len() < 512 {
        return false;
    }
    let revision = u16::from_le_bytes([data[0], data[1]]);
    if !matches!(revision, 0x0010 | 0x0011) {
        return false;
    }
    data[..512]
        .iter()
        .fold(0u8, |acc, &byte| acc.wrapping_add(byte))
        == 0
}

fn ata_attribute_meta(id: i64, raw: u64, normalized: i64) -> (String, Option<String>, RiskLevel) {
    let (name, unit, status) = match id {
        5 => (
            "Reallocated_Sector_Ct".to_string(),
            None,
            if raw > 10 {
                RiskLevel::CRITICO
            } else if raw > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
        9 => (
            "Power_On_Hours".to_string(),
            Some("h".to_string()),
            RiskLevel::NOMINAL,
        ),
        // Reintentos de arranque del motor y de recalibración: en un HDD son
        // señales mecánicas o de alimentación, no desgaste de superficie.
        10 => (
            "Spin_Retry_Count".to_string(),
            None,
            if raw > 0 {
                RiskLevel::CRITICO
            } else {
                RiskLevel::NOMINAL
            },
        ),
        11 => (
            "Calibration_Retry_Count".to_string(),
            None,
            if raw > 0 {
                RiskLevel::CRITICO
            } else {
                RiskLevel::NOMINAL
            },
        ),
        // Ciclos de arranque/parada y encendido: desgaste mecánico y de
        // alimentación, no daño de superficie. Se nombran para el informe.
        4 => ("Start_Stop_Count".to_string(), None, RiskLevel::NOMINAL),
        12 => ("Power_Cycle_Count".to_string(), None, RiskLevel::NOMINAL),
        // Retractación de emergencia del cabezal: valores altos apuntan a
        // cortes de alimentación, pero no condenan el medio por sí solos.
        192 => (
            "Power-Off_Retract_Count".to_string(),
            None,
            RiskLevel::NOMINAL,
        ),
        // Carga/descarga del cabezal (WD Green/Blue y portátiles). Es un
        // contador de desgaste: aviso a partir de 300 000 ciclos, sin elevar
        // la ruta ni exigir aceptación de riesgo.
        193 => (
            "Load_Cycle_Count".to_string(),
            None,
            if raw > 300_000 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
        187 => (
            "Reported_Uncorrect".to_string(),
            None,
            if raw > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
        // Errores internos de extremo a extremo (WD/SanDisk): indican que el
        // dato se corrompió dentro del propio disco, aunque el medio lo leyera.
        184 => (
            "End-to-End_Error".to_string(),
            None,
            if raw > 0 {
                RiskLevel::CRITICO
            } else {
                RiskLevel::NOMINAL
            },
        ),
        // Timeout de comando: puede ser cable/alimentación/puente o firmware.
        // Se muestra como precaución, no como sentencia de muerte del medio.
        188 => (
            "Command_Timeout".to_string(),
            None,
            if raw > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
        190 => (
            "Airflow_Temperature_Cel".to_string(),
            Some("°C".to_string()),
            temperature_status(raw as i64),
        ),
        194 => (
            "Temperature_Celsius".to_string(),
            Some("°C".to_string()),
            temperature_status(raw as i64),
        ),
        197 => (
            "Current_Pending_Sector".to_string(),
            None,
            if raw > 8 {
                RiskLevel::CRITICO
            } else if raw > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
        198 => (
            "Offline_Uncorrectable".to_string(),
            None,
            if raw > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
        199 => (
            "UDMA_CRC_Error_Count".to_string(),
            None,
            if raw > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
        241 => ("Total_LBAs_Written".to_string(), None, RiskLevel::NOMINAL),
        _ => (
            format!("Attribute_{id}"),
            None,
            if normalized > 0 && normalized <= 10 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
        ),
    };
    (name, unit, status)
}

fn temperature_status(temperature: i64) -> RiskLevel {
    if temperature >= 65 {
        RiskLevel::CRITICO
    } else if temperature >= 55 {
        RiskLevel::PRECAUCION
    } else {
        RiskLevel::NOMINAL
    }
}

/// Traduce los bits de `Critical_Warning` del NVMe Health Log a un nombre
/// legible. Un `Critical_Warning = 1` no dice nada por sí solo al técnico; el
/// nombre conserva el dato original y añade el motivo (repuesto bajo umbral,
/// temperatura, fiabilidad degradada, modo solo lectura, etc.).
fn nvme_critical_warning_name(bits: u64) -> String {
    const LABELS: [(u64, &str); 6] = [
        (0x01, "available_spare_below_threshold"),
        (0x02, "temperature_threshold_exceeded"),
        (0x04, "reliability_degraded"),
        (0x08, "media_read_only"),
        (0x10, "volatile_memory_backup_failed"),
        (0x20, "persistent_memory_read_only"),
    ];
    if bits == 0 {
        return "Critical_Warning".to_string();
    }
    let mut reasons: Vec<&str> = LABELS
        .iter()
        .filter(|(mask, _)| bits & mask != 0)
        .map(|(_, label)| *label)
        .collect();
    if bits & !0x3f != 0 {
        reasons.push("reserved_bits");
    }
    format!("Critical_Warning ({})", reasons.join(", "))
}

fn read_u48_le(bytes: &[u8]) -> u64 {
    let mut value = 0u64;
    for (i, byte) in bytes.iter().take(6).enumerate() {
        value |= (*byte as u64) << (8 * i);
    }
    value
}

fn read_u128_le(bytes: &[u8]) -> u128 {
    let mut buf = [0u8; 16];
    let n = bytes.len().min(16);
    buf[..n].copy_from_slice(&bytes[..n]);
    u128::from_le_bytes(buf)
}

fn saturating_i64(value: u128) -> i64 {
    if value > i64::MAX as u128 {
        i64::MAX
    } else {
        value as i64
    }
}

fn attribute_raw(attributes: &[SmartAttribute], id: i64) -> Option<u64> {
    attributes
        .iter()
        .find(|a| a.id == id)
        .map(|a| a.raw_value.max(0.0) as u64)
}

/// Decodifica el log page 0x02 (SMART / Health Information) de NVMe.
fn parse_nvme_health_log(data: &[u8]) -> Option<SmartTelemetry> {
    if data.len() < 512 {
        return None;
    }
    let critical_warning = data[0] as u64;
    let temperature_kelvin = u16::from_le_bytes([data[1], data[2]]);
    let available_spare = data[3] as u64;
    let spare_threshold = data[4] as u64;
    let percentage_used = data[5] as u64;
    let power_on_hours = saturating_i64(read_u128_le(&data[128..144]));
    let unsafe_shutdowns = saturating_i64(read_u128_le(&data[144..160]));
    let media_errors = saturating_i64(read_u128_le(&data[160..176]));
    let temperature_c = if temperature_kelvin > 200 {
        Some(temperature_kelvin as i64 - 273)
    } else {
        None
    };

    // Si el log está completamente a cero no hay evidencia real: no lo
    // convirtamos en un "disco sano".
    if critical_warning == 0
        && percentage_used == 0
        && power_on_hours == 0
        && media_errors == 0
        && temperature_c.is_none()
    {
        return None;
    }

    let mut attributes = vec![
        SmartAttribute {
            id: 0,
            name: nvme_critical_warning_name(critical_warning),
            raw_value: critical_warning as f64,
            normalized: if critical_warning == 0 { 100 } else { 0 },
            threshold: 0,
            status: if critical_warning == 0 {
                RiskLevel::NOMINAL
            } else {
                RiskLevel::CRITICO
            },
            unit: None,
        },
        SmartAttribute {
            id: 232,
            name: "Available_Spare".to_string(),
            raw_value: available_spare as f64,
            normalized: available_spare as i64,
            threshold: spare_threshold as i64,
            status: if available_spare <= spare_threshold {
                RiskLevel::CRITICO
            } else {
                RiskLevel::NOMINAL
            },
            unit: Some("%".to_string()),
        },
        SmartAttribute {
            id: 233,
            name: "Percentage_Used".to_string(),
            raw_value: percentage_used as f64,
            normalized: (100i64 - percentage_used as i64).max(0),
            threshold: 90,
            status: if percentage_used >= 90 {
                RiskLevel::CRITICO
            } else if percentage_used >= 80 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
            unit: Some("%".to_string()),
        },
        SmartAttribute {
            id: 160,
            name: "Media_Errors".to_string(),
            raw_value: media_errors as f64,
            normalized: if media_errors == 0 { 100 } else { 0 },
            threshold: 0,
            status: if media_errors > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
            unit: None,
        },
        SmartAttribute {
            id: 174,
            name: "Unsafe_Shutdowns".to_string(),
            raw_value: unsafe_shutdowns as f64,
            normalized: 100,
            threshold: 0,
            status: RiskLevel::NOMINAL,
            unit: None,
        },
        SmartAttribute {
            id: 9,
            name: "Power_On_Hours".to_string(),
            raw_value: power_on_hours as f64,
            normalized: 100,
            threshold: 0,
            status: RiskLevel::NOMINAL,
            unit: Some("h".to_string()),
        },
    ];
    if let Some(temp) = temperature_c {
        attributes.push(SmartAttribute {
            id: 194,
            name: "Composite_Temperature".to_string(),
            raw_value: temp as f64,
            normalized: temp,
            threshold: 0,
            status: temperature_status(temp),
            unit: Some("°C".to_string()),
        });
    }

    Some(SmartTelemetry {
        smart_supported: true,
        temperature_c,
        power_on_hours: Some(power_on_hours),
        reallocated_sectors: 0,
        pending_sectors: 0,
        uncorrectable_sectors: media_errors,
        read_latency_ms_p95: 0.0,
        io_timeouts_observed: 0,
        trim_enabled_likely: true,
        mechanical_symptoms: false,
        attributes,
    })
}

/// Construye la telemetría NVMe a partir de campos normalizados. Replica los
/// umbrales del Health Log nativo y se usa cuando los datos provienen de
/// `smartctl -j`.
#[cfg(any(windows, test))]
#[allow(clippy::too_many_arguments)]
fn nvme_telemetry_from_fields(
    critical_warning: i64,
    temperature_c: Option<i64>,
    available_spare: i64,
    spare_threshold: i64,
    percentage_used: i64,
    power_on_hours: i64,
    unsafe_shutdowns: i64,
    media_errors: i64,
) -> Option<SmartTelemetry> {
    let available_spare = available_spare.clamp(0, 100);
    let spare_threshold = spare_threshold.clamp(0, 100);
    let critical_warning = critical_warning.clamp(0, 255);
    let percentage_used = percentage_used.clamp(0, 255);
    let power_on_hours = power_on_hours.max(0);
    let unsafe_shutdowns = unsafe_shutdowns.max(0);
    let media_errors = media_errors.max(0);

    // Si todos los campos están a cero no hay evidencia real: no lo
    // convirtamos en un "disco sano".
    if critical_warning == 0
        && percentage_used == 0
        && power_on_hours == 0
        && media_errors == 0
        && temperature_c.is_none()
    {
        return None;
    }

    let mut attributes = vec![
        SmartAttribute {
            id: 0,
            name: nvme_critical_warning_name(critical_warning as u64),
            raw_value: critical_warning as f64,
            normalized: if critical_warning == 0 { 100 } else { 0 },
            threshold: 0,
            status: if critical_warning == 0 {
                RiskLevel::NOMINAL
            } else {
                RiskLevel::CRITICO
            },
            unit: None,
        },
        SmartAttribute {
            id: 232,
            name: "Available_Spare".to_string(),
            raw_value: available_spare as f64,
            normalized: available_spare,
            threshold: spare_threshold,
            status: if available_spare <= spare_threshold {
                RiskLevel::CRITICO
            } else {
                RiskLevel::NOMINAL
            },
            unit: Some("%".to_string()),
        },
        SmartAttribute {
            id: 233,
            name: "Percentage_Used".to_string(),
            raw_value: percentage_used as f64,
            normalized: (100 - percentage_used).max(0),
            threshold: 90,
            status: if percentage_used >= 90 {
                RiskLevel::CRITICO
            } else if percentage_used >= 80 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
            unit: Some("%".to_string()),
        },
        SmartAttribute {
            id: 160,
            name: "Media_Errors".to_string(),
            raw_value: media_errors as f64,
            normalized: if media_errors == 0 { 100 } else { 0 },
            threshold: 0,
            status: if media_errors > 0 {
                RiskLevel::PRECAUCION
            } else {
                RiskLevel::NOMINAL
            },
            unit: None,
        },
        SmartAttribute {
            id: 174,
            name: "Unsafe_Shutdowns".to_string(),
            raw_value: unsafe_shutdowns as f64,
            normalized: 100,
            threshold: 0,
            status: RiskLevel::NOMINAL,
            unit: None,
        },
        SmartAttribute {
            id: 9,
            name: "Power_On_Hours".to_string(),
            raw_value: power_on_hours as f64,
            normalized: 100,
            threshold: 0,
            status: RiskLevel::NOMINAL,
            unit: Some("h".to_string()),
        },
    ];
    if let Some(temp) = temperature_c {
        attributes.push(SmartAttribute {
            id: 194,
            name: "Composite_Temperature".to_string(),
            raw_value: temp as f64,
            normalized: temp,
            threshold: 0,
            status: temperature_status(temp),
            unit: Some("°C".to_string()),
        });
    }

    Some(SmartTelemetry {
        smart_supported: true,
        temperature_c,
        power_on_hours: Some(power_on_hours),
        reallocated_sectors: 0,
        pending_sectors: 0,
        uncorrectable_sectors: media_errors,
        read_latency_ms_p95: 0.0,
        io_timeouts_observed: 0,
        trim_enabled_likely: true,
        mechanical_symptoms: false,
        attributes,
    })
}

/// Respaldo opcional de SMART mediante `smartctl` (smartmontools) cuando los
/// IOCTL nativos no exponen telemetría, p. ej. tras algunos puentes USB-SATA.
///
/// No se empaqueta ni se descarga smartctl: solo se usa una instalación
/// existente en `%ProgramFiles%\smartmontools\bin\smartctl.exe` o
/// `%ProgramFiles(x86)%`. Se ejecuta con `-a -j` y un límite de 15 s; cualquier
/// error, timeout o JSON inservible se traduce en `None` (salud desconocida).
#[cfg(windows)]
pub fn query_smartctl(source_path: &str) -> Option<SmartTelemetry> {
    let executable = smartctl_executable()?;
    let device = smartctl_device_name(source_path)?;
    // Primer intento con autodetección de tipo de dispositivo.
    let first = run_smartctl(&executable, &device, &[]);
    if let Some(bytes) = first.as_deref() {
        if let Some(telemetry) = parse_smartctl_json(bytes) {
            return Some(telemetry);
        }
    }
    // Si hubo salida pero sin telemetría interpretable, algunos puentes
    // USB-SATA/sunplus solo responden forzando ATA passthrough.
    if smartctl_should_retry_sat(first.as_deref()) {
        let retry = run_smartctl(&executable, &device, &["-d", "sat"])?;
        return parse_smartctl_json(&retry);
    }
    None
}

/// Decide si merece la pena reintentar con `-d sat`: solo cuando el primer
/// intento terminó y produjo algo de texto, pero no telemetría SMART.
#[cfg(any(windows, test))]
fn smartctl_should_retry_sat(first_output: Option<&[u8]>) -> bool {
    first_output.is_some_and(|bytes| bytes.iter().any(|byte| !byte.is_ascii_whitespace()))
}

/// Ejecuta `smartctl -a -j [extra_args...] <device>` con un límite de 15 s y
/// devuelve stdout. Se leen stdout/stderr en hilos separados para que un
/// volcado grande no llene el pipe y bloquee al proceso mientras se vigila el
/// timeout. Cualquier fallo de lanzamiento o timeout devuelve `None`.
#[cfg(windows)]
fn run_smartctl(
    executable: &std::path::Path,
    device: &str,
    extra_args: &[&str],
) -> Option<Vec<u8>> {
    use std::io::Read;
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const TIMEOUT: Duration = Duration::from_secs(15);

    let mut command = Command::new(executable);
    command.arg("-a").arg("-j");
    for arg in extra_args {
        command.arg(arg);
    }
    let mut child = command
        .arg(device)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .ok()?;

    let mut stdout = child.stdout.take()?;
    let mut stderr = child.stderr.take()?;
    let stdout_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stdout.read_to_end(&mut buffer);
        buffer
    });
    let stderr_reader = std::thread::spawn(move || {
        let mut buffer = Vec::new();
        let _ = stderr.read_to_end(&mut buffer);
        buffer
    });

    let deadline = Instant::now() + TIMEOUT;
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    timed_out = true;
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                timed_out = true;
                break;
            }
        }
    }

    let stdout_bytes = stdout_reader.join().ok()?;
    let _ = stderr_reader.join();
    if timed_out {
        return None;
    }
    Some(stdout_bytes)
}

#[cfg(not(windows))]
pub fn query_smartctl(_source_path: &str) -> Option<SmartTelemetry> {
    None
}

#[cfg(windows)]
fn smartctl_executable() -> Option<std::path::PathBuf> {
    for variable in ["ProgramFiles", "ProgramFiles(x86)"] {
        let Ok(base) = std::env::var(variable) else {
            continue;
        };
        let candidate = std::path::Path::new(&base)
            .join("smartmontools")
            .join("bin")
            .join("smartctl.exe");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

/// Traduce `\\.\PhysicalDriveN` al nombre `pdN` que acepta smartctl en Windows.
/// Las rutas POSIX se pasan sin cambios.
#[cfg(any(windows, test))]
fn smartctl_device_name(source_path: &str) -> Option<String> {
    if let Some(rest) = source_path.strip_prefix(r"\\.\PhysicalDrive") {
        if !rest.is_empty() && rest.bytes().all(|byte| byte.is_ascii_digit()) {
            return Some(format!("pd{rest}"));
        }
    }
    if source_path.starts_with("/dev/") {
        return Some(source_path.to_string());
    }
    None
}

/// Traduce el JSON de `smartctl -a -j`. smartctl usa códigos de salida
/// distintos de cero para advertencias, así que no se exige éxito del proceso:
/// solo un documento JSON interpretable.
#[cfg(any(windows, test))]
fn parse_smartctl_json(bytes: &[u8]) -> Option<SmartTelemetry> {
    let value: serde_json::Value = serde_json::from_slice(bytes).ok()?;
    if value.get("nvme_smart_health_information_log").is_some() {
        return parse_smartctl_nvme(&value);
    }
    parse_smartctl_ata(&value)
}

#[cfg(any(windows, test))]
fn parse_smartctl_ata(value: &serde_json::Value) -> Option<SmartTelemetry> {
    let table = value.pointer("/ata_smart_attributes/table")?.as_array()?;
    let mut attributes = Vec::with_capacity(table.len());
    let mut seen = [false; 256];
    for row in table {
        let Some(id) = row.get("id").and_then(serde_json::Value::as_i64) else {
            continue;
        };
        if !(0..256).contains(&id) || seen[id as usize] {
            continue;
        }
        seen[id as usize] = true;
        let normalized = row
            .get("value")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let threshold = row
            .get("thresh")
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0);
        let raw = smartctl_raw_value(row);
        let (name, unit, status) = ata_attribute_meta(id, raw, normalized);
        attributes.push(SmartAttribute {
            id,
            name,
            raw_value: raw as f64,
            normalized,
            threshold,
            status,
            unit,
        });
    }
    let failed = value
        .pointer("/smart_status/passed")
        .and_then(serde_json::Value::as_bool)
        == Some(false);
    ata_telemetry_from_attributes(attributes, failed)
}

#[cfg(any(windows, test))]
fn smartctl_raw_value(row: &serde_json::Value) -> u64 {
    match row.pointer("/raw/value") {
        Some(serde_json::Value::Number(number)) => number
            .as_u64()
            .or_else(|| number.as_i64().map(|value| value.max(0) as u64))
            .unwrap_or(0),
        Some(serde_json::Value::String(text)) => text
            .split_whitespace()
            .next()
            .and_then(|token| token.parse::<u64>().ok())
            .unwrap_or(0),
        _ => 0,
    }
}

#[cfg(any(windows, test))]
fn parse_smartctl_nvme(value: &serde_json::Value) -> Option<SmartTelemetry> {
    let log = value.get("nvme_smart_health_information_log")?;
    let field = |name: &str| {
        log.get(name)
            .and_then(serde_json::Value::as_i64)
            .unwrap_or(0)
    };
    let temperature_c = log
        .get("temperature")
        .and_then(serde_json::Value::as_i64)
        .filter(|temperature| (0..=150).contains(temperature));
    nvme_telemetry_from_fields(
        field("critical_warning"),
        temperature_c,
        field("available_spare"),
        field("available_spare_threshold"),
        field("percentage_used"),
        field("power_on_hours"),
        field("unsafe_shutdowns"),
        field("media_errors"),
    )
}

/// Mide latencia de lectura real con muestras pequeñas y espaciadas. Un error
/// de E/S cuenta como timeout y no aborta el triaje.
pub fn measure_read_latency(device: &mut ReadOnlyBlockDevice, samples: usize) -> (f64, i64) {
    if samples == 0 || device.total_sectors == 0 {
        return (0.0, 0);
    }
    let span = device.total_sectors.saturating_sub(32).max(1);
    let mut latencies: Vec<f64> = Vec::with_capacity(samples);
    let mut timeouts = 0i64;

    for index in 0..samples {
        let lba = if samples <= 1 {
            0
        } else {
            (span.saturating_mul(index as u64) / (samples as u64 - 1))
                .min(device.total_sectors.saturating_sub(1))
        };
        let started = Instant::now();
        match device.read_sectors_labeled(lba, 32, "TRIAGE_LATENCY_PROBE", 0) {
            Ok(data) if !data.is_empty() => {
                latencies.push(started.elapsed().as_secs_f64() * 1000.0);
            }
            _ => timeouts += 1,
        }
    }

    latencies.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let p95 = if latencies.is_empty() {
        0.0
    } else {
        let index = ((latencies.len() as f64 * 0.95).ceil() as usize)
            .saturating_sub(1)
            .min(latencies.len() - 1);
        latencies[index]
    };
    ((p95 * 100.0).round() / 100.0, timeouts)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn smart_sector() -> Vec<u8> {
        let mut data = vec![0u8; 512];
        data[0] = 0x10; // revisión SMART (u16 = 0x0010)
        let mut put = |index: usize, id: u8, normalized: u8, raw: u64| {
            let offset = 2 + index * 12;
            data[offset] = id;
            data[offset + 1] = 0;
            data[offset + 2] = 0;
            data[offset + 3] = normalized;
            data[offset + 4] = normalized;
            for i in 0..6 {
                data[offset + 5 + i] = ((raw >> (8 * i)) & 0xff) as u8;
            }
        };
        put(0, 5, 38, 12); // reasignados
        put(1, 9, 99, 4120); // horas
        put(2, 194, 48, 0x00211a); // temperatura empaquetada: actual 0x1A = 26
        put(3, 197, 72, 64); // pendientes
        put(4, 198, 80, 18); // no corregibles
                             // Checksum ATA: los 512 bytes deben sumar 0 (mod 256).
        let sum = data[..512]
            .iter()
            .fold(0u8, |acc, &byte| acc.wrapping_add(byte));
        data[511] = data[511].wrapping_sub(sum);
        data
    }

    #[test]
    fn parse_ata_smart_extracts_key_attributes() {
        let attributes = parse_ata_smart(&smart_sector());
        assert_eq!(attribute_raw(&attributes, 5), Some(12));
        assert_eq!(attribute_raw(&attributes, 9), Some(4120));
        // Solo el byte bajo es la temperatura actual, no los 48 bits.
        assert_eq!(attribute_raw(&attributes, 194), Some(26));
        assert_eq!(attribute_raw(&attributes, 197), Some(64));
        assert_eq!(attribute_raw(&attributes, 198), Some(18));
        assert!(attributes.iter().any(|a| a.name == "Reallocated_Sector_Ct"));
        assert!(attributes
            .iter()
            .any(|a| a.status == RiskLevel::CRITICO && a.id == 197));
    }

    #[test]
    fn parse_ata_smart_rejects_short_buffers() {
        assert!(parse_ata_smart(&[0u8; 100]).is_empty());
    }

    #[test]
    fn ata_interface_and_mechanical_attributes_are_classified() {
        // Un CRC alto es cable/puerto: precaución, no sentencia de muerte.
        let (name, _, status) = ata_attribute_meta(199, 7, 100);
        assert_eq!(name, "UDMA_CRC_Error_Count");
        assert_eq!(status, RiskLevel::PRECAUCION);
        let (name, _, status) = ata_attribute_meta(188, 3, 100);
        assert_eq!(name, "Command_Timeout");
        assert_eq!(status, RiskLevel::PRECAUCION);
        // Reintentos de motor/recalibración y errores internos son críticos.
        for id in [10, 11, 184] {
            let (_, _, status) = ata_attribute_meta(id, 1, 100);
            assert_eq!(status, RiskLevel::CRITICO, "atributo {id}");
        }
        assert_eq!(ata_attribute_meta(198, 0, 100).2, RiskLevel::NOMINAL);
        // Contadores de desgaste mecánico: se nombran y solo avisan al superar
        // el umbral conservador de ciclos de carga.
        assert_eq!(ata_attribute_meta(4, 900, 200).0, "Start_Stop_Count");
        assert_eq!(ata_attribute_meta(12, 900, 200).0, "Power_Cycle_Count");
        assert_eq!(ata_attribute_meta(192, 5, 200).0, "Power-Off_Retract_Count");
        assert_eq!(ata_attribute_meta(193, 120_000, 90).2, RiskLevel::NOMINAL);
        assert_eq!(
            ata_attribute_meta(193, 350_000, 40).2,
            RiskLevel::PRECAUCION
        );
    }

    #[test]
    fn nvme_critical_warning_bits_are_named() {
        assert_eq!(nvme_critical_warning_name(0), "Critical_Warning");
        assert_eq!(
            nvme_critical_warning_name(0x01),
            "Critical_Warning (available_spare_below_threshold)"
        );
        let both = nvme_critical_warning_name(0x06);
        assert!(both.contains("temperature_threshold_exceeded"));
        assert!(both.contains("reliability_degraded"));
        assert!(nvme_critical_warning_name(0x80).contains("reserved_bits"));
    }

    #[test]
    fn parse_ata_smart_rejects_invalid_checksum() {
        let mut data = smart_sector();
        data[5] ^= 0xFF; // corrompe un atributo sin actualizar el checksum
        assert!(parse_ata_smart(&data).is_empty());
    }

    #[test]
    fn parse_ata_smart_rejects_non_smart_page() {
        // Basura como la que devuelve IOCTL_STORAGE_PREDICT_FAILURE en NVMe.
        let mut data = vec![0xBEu8; 512];
        data[0] = 0x00;
        data[1] = 0x00;
        assert!(parse_ata_smart(&data).is_empty());
    }

    #[test]
    fn parse_nvme_health_log_extracts_health() {
        let mut data = vec![0u8; 512];
        data[0] = 0;
        let temperature = 273u16 + 41;
        data[1..3].copy_from_slice(&temperature.to_le_bytes());
        data[3] = 100;
        data[4] = 10;
        data[5] = 7;
        data[128..136].copy_from_slice(&1980u64.to_le_bytes());
        data[144..152].copy_from_slice(&3u64.to_le_bytes());
        data[160..168].copy_from_slice(&2u64.to_le_bytes());

        let telemetry = parse_nvme_health_log(&data).expect("nvme health");
        assert!(telemetry.smart_supported);
        assert_eq!(telemetry.temperature_c, Some(41));
        assert_eq!(telemetry.power_on_hours, Some(1980));
        assert_eq!(telemetry.uncorrectable_sectors, 2);
        assert!(telemetry
            .attributes
            .iter()
            .any(|a| a.name == "Percentage_Used" && a.raw_value == 7.0));
    }

    #[test]
    fn parse_nvme_health_log_all_zero_is_unknown() {
        assert!(parse_nvme_health_log(&[0u8; 512]).is_none());
    }

    #[test]
    fn smartctl_device_name_maps_windows_physical_drives() {
        assert_eq!(
            smartctl_device_name(r"\\.\PhysicalDrive3").as_deref(),
            Some("pd3")
        );
        assert_eq!(
            smartctl_device_name("/dev/sda").as_deref(),
            Some("/dev/sda")
        );
        assert_eq!(smartctl_device_name(r"C:\imagen.img"), None);
        assert_eq!(smartctl_device_name(r"\\.\PhysicalDriveX"), None);
    }

    #[test]
    fn smartctl_retry_sat_only_when_first_attempt_returned_output() {
        assert!(!smartctl_should_retry_sat(None));
        assert!(!smartctl_should_retry_sat(Some(b"")));
        assert!(!smartctl_should_retry_sat(Some(b" \r\n\t")));
        assert!(smartctl_should_retry_sat(Some(
            b"Smartctl open device: pd3 failed: INQUIRY failed"
        )));
        // Aunque el primer JSON sea inservible, un reintento con `-d sat` es
        // válido: la decisión no depende de que el texto sea JSON.
        assert!(smartctl_should_retry_sat(Some(b"{}")));
    }

    #[test]
    fn parse_smartctl_ata_json_extracts_key_attributes() {
        let value = serde_json::json!({
            "smart_status": { "passed": true },
            "ata_smart_attributes": {
                "table": [
                    { "id": 5, "name": "Reallocated_Sector_Ct", "value": 100, "thresh": 10, "raw": { "value": 12 } },
                    { "id": 9, "name": "Power_On_Hours", "value": 99, "thresh": 0, "raw": { "value": 4120 } },
                    { "id": 194, "name": "Temperature_Celsius", "value": 48, "thresh": 0, "raw": { "value": 26 } },
                    { "id": 197, "name": "Current_Pending_Sector", "value": 72, "thresh": 0, "raw": { "value": 64 } },
                    { "id": 198, "name": "Offline_Uncorrectable", "value": 80, "thresh": 0, "raw": { "value": 18 } }
                ]
            }
        });
        let bytes = serde_json::to_vec(&value).expect("json");
        let telemetry = parse_smartctl_json(&bytes).expect("telemetría ATA smartctl");
        assert!(telemetry.smart_supported);
        assert!(!telemetry.mechanical_symptoms);
        assert_eq!(telemetry.temperature_c, Some(26));
        assert_eq!(telemetry.power_on_hours, Some(4120));
        assert_eq!(telemetry.reallocated_sectors, 12);
        assert_eq!(telemetry.pending_sectors, 64);
        assert_eq!(telemetry.uncorrectable_sectors, 18);
        assert!(telemetry
            .attributes
            .iter()
            .any(|a| a.name == "Reallocated_Sector_Ct" && a.raw_value == 12.0));
    }

    #[test]
    fn parse_smartctl_ata_failed_status_escalates_symptoms() {
        let value = serde_json::json!({
            "smart_status": { "passed": false },
            "ata_smart_attributes": {
                "table": [
                    { "id": 9, "name": "Power_On_Hours", "value": 99, "thresh": 0, "raw": { "value": 500 } }
                ]
            }
        });
        let bytes = serde_json::to_vec(&value).expect("json");
        let telemetry = parse_smartctl_json(&bytes).expect("telemetría ATA smartctl");
        assert!(telemetry.mechanical_symptoms);
        assert_eq!(telemetry.power_on_hours, Some(500));
    }

    #[test]
    fn parse_smartctl_nvme_json_extracts_health() {
        let value = serde_json::json!({
            "nvme_smart_health_information_log": {
                "critical_warning": 0,
                "temperature": 41,
                "available_spare": 100,
                "available_spare_threshold": 10,
                "percentage_used": 7,
                "power_on_hours": 1980,
                "unsafe_shutdowns": 3,
                "media_errors": 2
            }
        });
        let bytes = serde_json::to_vec(&value).expect("json");
        let telemetry = parse_smartctl_json(&bytes).expect("telemetría NVMe smartctl");
        assert!(telemetry.smart_supported);
        assert_eq!(telemetry.temperature_c, Some(41));
        assert_eq!(telemetry.power_on_hours, Some(1980));
        assert_eq!(telemetry.uncorrectable_sectors, 2);
        assert!(telemetry
            .attributes
            .iter()
            .any(|a| a.name == "Percentage_Used" && a.raw_value == 7.0));
    }

    #[test]
    fn parse_smartctl_json_rejects_invalid_or_empty_output() {
        assert!(parse_smartctl_json(b"not json").is_none());
        assert!(parse_smartctl_json(b"{}").is_none());
        let value = serde_json::json!({ "ata_smart_attributes": { "table": [] } });
        let bytes = serde_json::to_vec(&value).expect("json");
        assert!(parse_smartctl_json(&bytes).is_none());
    }

    #[test]
    fn temperature_thresholds_are_monotonic() {
        assert_eq!(temperature_status(40), RiskLevel::NOMINAL);
        assert_eq!(temperature_status(55), RiskLevel::PRECAUCION);
        assert_eq!(temperature_status(65), RiskLevel::CRITICO);
    }

    /// Regresión: `STORAGE_PROTOCOL_SPECIFIC_DATA` debe empezar en el byte 8
    /// (`AdditionalParameters`), no en el 12. Con el 12 Windows devuelve
    /// ERROR_INVALID_PARAMETER (87).
    #[cfg(windows)]
    #[test]
    fn nvme_query_buffer_uses_protocol_data_offset_eight() {
        let buffer = super::win::nvme_health_query_buffer();
        assert_eq!(buffer.len(), 52);
        let word = |start: usize| u32::from_le_bytes(buffer[start..start + 4].try_into().unwrap());
        assert_eq!(word(0), 50); // StorageDeviceProtocolSpecificProperty
        assert_eq!(word(4), 0); // PropertyStandardQuery
        assert_eq!(word(8), 3); // ProtocolTypeNvme
        assert_eq!(word(12), 2); // NVMeDataTypeLogPage
        assert_eq!(word(16), 2); // NVME_LOG_PAGE_HEALTH_INFO
        assert_eq!(word(24), 40); // ProtocolDataOffset = sizeof(SPEC)
        assert_eq!(word(28), 512); // ProtocolDataLength
    }

    /// Diagnóstico manual: requiere Administrador y hardware real.
    /// `cargo test probe_real_devices -- --ignored --nocapture`
    #[test]
    #[ignore = "requiere Administrador y hardware real"]
    fn probe_real_devices() {
        use crate::contract::DeviceInterfaceType;
        for path in [r"\\.\PhysicalDrive0", r"\\.\PhysicalDrive1"] {
            let as_nvme = query_device_health(path, &DeviceInterfaceType::Nvme);
            let as_sata = query_device_health(path, &DeviceInterfaceType::SataHdd);
            println!("{path} as_nvme={as_nvme:?}");
            println!("{path} as_sata={as_sata:?}");
        }
    }
}
