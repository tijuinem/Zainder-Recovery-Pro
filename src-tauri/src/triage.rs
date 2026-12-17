//! Puerto de server/engine/triage.ts — Level 0 triage (solo cabeceras de
//! particiones y firmas VBR, sin escaneo de datos de usuario).

use serde::{Deserialize, Serialize};

use crate::contract::{
    DeviceInterfaceType, DiskDevice, FilesystemType, RecommendedRoute, RiskLevel, SmartAttribute,
    SmartTelemetry, TriageAdvisory, TriageReport,
};
use crate::error::EngineResult;

/// Igual a `SimulatedBadZone` del TS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SimulatedBadZone {
    pub start_lba: u64,
    pub count: u64,
    pub recoverable_on_retry: bool,
    pub reason: String,
}

/// Igual a `DeviceHardwareProfile` del TS.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeviceHardwareProfile {
    pub model: String,
    pub serial_number: String,
    pub interface_type: DeviceInterfaceType,
    pub smart: SmartTelemetry,
    pub description: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub simulated_bad_sectors: Option<Vec<SimulatedBadZone>>,
}

/// Serializa el tipo de interfaz con el mismo literal que emite el contrato
/// (JS imprime el valor del enum, p. ej. "NVME", "SATA_HDD").
fn interface_type_label(t: DeviceInterfaceType) -> &'static str {
    match t {
        DeviceInterfaceType::Nvme => "NVME",
        DeviceInterfaceType::SataHdd => "SATA_HDD",
        DeviceInterfaceType::SataSsd => "SATA_SSD",
        DeviceInterfaceType::UsbFlash => "USB_FLASH",
        DeviceInterfaceType::SdCard => "SD_CARD",
        DeviceInterfaceType::RawImage => "RAW_IMAGE",
    }
}

/// Atributos SMART en estado crítico que no están representados por los
/// contadores clásicos (5/197/198). Incluye `Critical_Warning` de NVMe, el
/// repuesto disponible bajo umbral, el desgaste (`Percentage_Used`) y la
/// temperatura. Así un NVMe con advertencia crítica pero sin `media_errors` no
/// se queda en "nominal".
fn critical_smart_attributes(smart: &SmartTelemetry) -> Vec<&SmartAttribute> {
    smart
        .attributes
        .iter()
        .filter(|attribute| attribute.status == RiskLevel::CRITICO)
        .filter(|attribute| !matches!(attribute.id, 5 | 197 | 198))
        .collect()
}

/// Valor crudo de un atributo SMART por ID (0 si el atributo no está).
///
/// Se usa para los contadores de interfaz ATA: 199 (`UDMA_CRC_Error_Count`) y
/// 188 (`Command_Timeout`). No cambian la ruta por sí solos porque suelen
/// apuntar al cable/puerto/alimentación, no a los platos.
fn smart_attribute_raw(smart: &SmartTelemetry, id: i64) -> u64 {
    smart
        .attributes
        .iter()
        .find(|attribute| attribute.id == id)
        .map(|attribute| attribute.raw_value.max(0.0) as u64)
        .unwrap_or(0)
}

/// Puerto de `evaluateLevel0Triage(sessionId, deviceMeta, blockDevice, smart)`.
/// `blockDevice` se pasa por `&mut` porque `parse_partitions` necesita
/// `read_at`/`read_sectors` (solo lectura del origen).
pub fn evaluate_level0_triage(
    session_id: &str,
    device_meta: &DiskDevice,
    block_device: &mut crate::read_only::ReadOnlyBlockDevice,
    smart: &SmartTelemetry,
) -> EngineResult<TriageReport> {
    // Level 0 inspects only partition headers & VBR signatures (no user data scan)
    let parsed = crate::parsers::partitions::parse_partitions(block_device)?;
    let partitions = parsed.partitions;

    let bitlocker_partition_offsets: Vec<u64> = partitions
        .iter()
        .filter(|p| p.is_encrypted || p.filesystem_type == FilesystemType::Bitlocker)
        .map(|p| p.start_lba)
        .collect();

    let bitlocker_detected = !bitlocker_partition_offsets.is_empty();
    let trim_likely = smart.trim_enabled_likely
        || device_meta.interface_type == DeviceInterfaceType::Nvme
        || device_meta.interface_type == DeviceInterfaceType::SataSsd;
    // Un dispositivo de bloque real sin SMART no es "sano": es desconocido.
    // Las imágenes no exponen SMART y no deben recibir esta advertencia.
    let smart_unknown =
        !smart.smart_supported && device_meta.is_system_block_device.unwrap_or(false);

    let mut advisories: Vec<TriageAdvisory> = Vec::new();

    let critical_attributes = critical_smart_attributes(smart);
    let critical_non_wear = critical_attributes
        .iter()
        .any(|attribute| attribute.id != 233);
    let interface_crc_errors = smart_attribute_raw(smart, 199);
    let command_timeouts = smart_attribute_raw(smart, 188);

    if smart.mechanical_symptoms {
        advisories.push(TriageAdvisory {
            code: "MECH_SYMPTOMS".to_string(),
            severity: RiskLevel::CRITICO,
            title: "Síntomas mecánicos detectados en la unidad".to_string(),
            explanation: "Se registraron reintentos de cabezal, errores no corregibles o tiempos de respuesta anómalos. Seguir leyendo puede agravar el daño físico de los platos.".to_string(),
        });
    }

    if smart.pending_sectors > 0 || smart.reallocated_sectors > 0 || smart.uncorrectable_sectors > 0
    {
        advisories.push(TriageAdvisory {
            code: "SMART_BAD_SECTORS".to_string(),
            severity: if smart.pending_sectors > 16 || smart.uncorrectable_sectors > 0 {
                RiskLevel::CRITICO
            } else {
                RiskLevel::PRECAUCION
            },
            title: format!(
                "Sectores degradados en SMART ({} reasignados, {} pendientes)",
                smart.reallocated_sectors, smart.pending_sectors
            ),
            explanation: "La unidad presenta sectores inestables. Se recomienda crear una imagen sector a sector (Nivel 2/3) antes de ejecutar un análisis lógico directo.".to_string(),
        });
    }

    if !critical_attributes.is_empty() {
        let names: Vec<String> = critical_attributes
            .iter()
            .map(|attribute| attribute.name.clone())
            .take(4)
            .collect();
        advisories.push(TriageAdvisory {
            code: "SMART_CRITICAL_ATTRIBUTE".to_string(),
            severity: RiskLevel::CRITICO,
            title: format!("Atributo SMART en estado crítico: {}", names.join(", ")),
            explanation: "La telemetría SMART marca al menos un atributo en estado crítico (advertencia del controlador, repuesto agotándose, desgaste extremo o temperatura elevada). No se puede confirmar que la unidad sea estable para lecturas intensivas; crea una imagen antes de analizar.".to_string(),
        });
    }

    // Los contadores de interfaz no son daño de superficie: un cable SATA mal
    // apantallado, un puerto USB o una alimentación inestable generan CRC y
    // timeouts sin que los platos estén dañados. Un laboratorio condenaría la
    // unidad solo tras descartar cable/puerto; el triaje debe decir lo mismo.
    if interface_crc_errors > 0 || command_timeouts > 0 {
        advisories.push(TriageAdvisory {
            code: "INTERFACE_ERRORS".to_string(),
            severity: RiskLevel::PRECAUCION,
            title: format!(
                "Errores de interfaz/cable (CRC {} · timeouts de comando {})",
                interface_crc_errors, command_timeouts
            ),
            explanation: "Los contadores UDMA CRC y los timeouts de comando suelen indicar cable, puerto, alimentación o puente USB, no necesariamente daño en los platos. Sustituye el cable o adaptador, evita hubs y repite el triaje antes de condenar la unidad. Si además hay sectores pendientes o reasignados, trátalos como daño de media.".to_string(),
        });
    }

    if smart.io_timeouts_observed > 0 || smart.read_latency_ms_p95 > 120.0 {
        advisories.push(TriageAdvisory {
            code: "IO_INSTABILITY".to_string(),
            severity: RiskLevel::PRECAUCION,
            title: format!(
                "Inestabilidad de lectura (P95 {} ms · {} timeouts)",
                smart.read_latency_ms_p95, smart.io_timeouts_observed
            ),
            explanation: "La latencia elevada indica zonas lentas o bloqueos parciales de lectura. Evita escaneos lógicos repetitivos sobre el disco original.".to_string(),
        });
    }

    if bitlocker_detected {
        advisories.push(TriageAdvisory {
            code: "BITLOCKER_DETECTED".to_string(),
            severity: RiskLevel::PRECAUCION,
            title: "Cifrado BitLocker detectado (-FVE-FS-)".to_string(),
            explanation: "Una o más particiones muestran la firma de volumen cifrado BitLocker. Sin la clave de recuperación de 48 dígitos o la clave FVEK desbloqueada, los metadatos y archivos no pueden interpretarse en texto claro.".to_string(),
        });
    }

    if trim_likely {
        advisories.push(TriageAdvisory {
            code: "SSD_TRIM_LIMITATION".to_string(),
            severity: RiskLevel::PRECAUCION,
            title: "Almacenamiento sólido con soporte TRIM / Deallocate probable".to_string(),
            explanation: "En unidades SSD/NVMe, el sistema operativo envía comandos TRIM al borrar archivos. El controlador puede devolver ceros en los bloques liberados; no es posible garantizar la recuperación de archivos borrados.".to_string(),
        });
    }

    if smart_unknown {
        advisories.push(TriageAdvisory {
            code: "SMART_UNAVAILABLE".to_string(),
            severity: RiskLevel::PRECAUCION,
            title: "Salud SMART desconocida para este disco".to_string(),
            explanation: "El sistema no expuso telemetría SMART utilizable (puente USB, controlador RAID, permisos o firmware). No se puede confirmar que la unidad esté sana. Si los datos son importantes, crea una imagen sectorial antes de recorrer estructuras lógicas.".to_string(),
        });
    }

    // Un disco puede leerse en crudo aunque sus volúmenes estén montados, pero
    // Windows sigue escribiendo metadatos (registro, índices, caché) durante la
    // lectura. La imagen o el análisis pueden capturar un estado incoherente.
    if let Some(mount) = device_meta
        .mount_point
        .as_deref()
        .filter(|mount| !mount.trim().is_empty())
    {
        advisories.push(TriageAdvisory {
            code: "MOUNTED_VOLUME".to_string(),
            severity: RiskLevel::PRECAUCION,
            title: format!("Origen montado ({mount}): posibles escrituras del sistema"),
            explanation: "Windows puede escribir metadatos mientras se lee el disco completo, así que la imagen o el análisis pueden capturar un estado incoherente. Para máxima coherencia, usa un bloqueador de escritura o desconecta la unidad del sistema operativo antes de clonar. La lectura de esta aplicación sigue siendo O_RDONLY.".to_string(),
        });
    }

    if advisories.is_empty() {
        advisories.push(TriageAdvisory {
            code: "HEALTHY_NOMINAL".to_string(),
            severity: RiskLevel::NOMINAL,
            title: "Estado físico nominal para análisis lógico en solo lectura".to_string(),
            explanation: "Sin sectores pendientes, timeouts ni síntomas mecánicos. Es seguro continuar al Nivel 1 en modo estricto de solo lectura.".to_string(),
        });
    }

    let mut overall_risk = RiskLevel::NOMINAL;
    let mut recommended_route = RecommendedRoute::Level1Logical;
    let mut recommendation_code = "LOGICAL_OK".to_string();
    let mut recommendation_headline =
        "Apto para Análisis Lógico de Solo Lectura (Nivel 1)".to_string();
    let mut recommendation_detail = "La telemetría de estabilidad es nominal. Puedes inspeccionar tablas de particiones y sistemas de archivos en modo estricto de solo lectura.".to_string();
    let mut allow_direct_logical_analysis = true;
    let mut requires_explicit_risk_ack = false;

    if smart.mechanical_symptoms || smart.uncorrectable_sectors >= 10 {
        overall_risk = RiskLevel::CRITICO;
        recommended_route = RecommendedRoute::Level5LabReferral;
        recommendation_code = "LAB_STOP".to_string();
        recommendation_headline =
            "DETENER LECTURA — Derivar a laboratorio especializado (Nivel 5)".to_string();
        recommendation_detail = "Los síntomas mecánicos y errores no corregibles indican riesgo alto de fallo irreversible. Desconecta la unidad y evita cualquier análisis lógico o imagen por software convencional.".to_string();
        allow_direct_logical_analysis = false;
        requires_explicit_risk_ack = true;
    } else if critical_non_wear
        || smart.pending_sectors > 8
        || smart.io_timeouts_observed >= 2
        || smart.read_latency_ms_p95 > 200.0
    {
        overall_risk = RiskLevel::CRITICO;
        recommended_route = RecommendedRoute::Level3DeepImage;
        if critical_non_wear {
            recommendation_code = "DEEP_IMAGE_CRITICAL_ATTRIBUTE".to_string();
            recommendation_headline =
                "Atributo SMART crítico: recomendado imagen profunda (Nivel 3) antes de analizar"
                    .to_string();
            recommendation_detail = "La telemetría SMART marca un atributo en estado crítico (advertencia del controlador, repuesto agotándose o temperatura elevada). Realiza primero una imagen sectorial con reintentos sobre un destino sano y reduce las lecturas directas.".to_string();
        } else {
            recommendation_code = "DEEP_IMAGE_BAD_SECTORS".to_string();
            recommendation_headline =
                "Recomendado: Imagen profunda con reintentos (Nivel 3) antes de analizar"
                    .to_string();
            recommendation_detail = "Se detectaron sectores pendientes y timeouts de E/S. Analizar directamente el origen puede forzar reasignaciones o cuelgues. Realiza primero una imagen sectorial en un destino sano.".to_string();
        }
        allow_direct_logical_analysis = true;
        requires_explicit_risk_ack = true;
    } else if !critical_attributes.is_empty()
        || smart.reallocated_sectors > 0
        || smart.pending_sectors > 0
        || smart.read_latency_ms_p95 > 80.0
    {
        // Aquí solo pueden quedar atributos críticos de desgaste
        // (`Percentage_Used`); el resto ya habría escalado a Nivel 3.
        overall_risk = if critical_attributes.is_empty() {
            RiskLevel::PRECAUCION
        } else {
            RiskLevel::CRITICO
        };
        recommended_route = RecommendedRoute::Level2FastImage;
        if critical_attributes.is_empty() {
            recommendation_code = "FAST_IMAGE".to_string();
            recommendation_headline =
                "Recomendado: Imagen rápida con mapa de sectores (Nivel 2) antes de analizar"
                    .to_string();
            recommendation_detail = "Existen indicios tempranos de desgaste. Se aconseja clonar primero a imagen en disco sano antes de recorrer estructuras lógicas.".to_string();
        } else {
            recommendation_code = "FAST_IMAGE_WEAR".to_string();
            recommendation_headline =
                "Desgaste SMART elevado: recomendado imagen rápida (Nivel 2) antes de analizar"
                    .to_string();
            recommendation_detail = "El disco declara un desgaste crítico. Se aconseja priorizar una imagen rápida en un destino sano antes de recorrer estructuras lógicas, evitando pasadas intensivas sobre el origen.".to_string();
        }
        allow_direct_logical_analysis = true;
        requires_explicit_risk_ack = true;
    }

    // Un aviso de cable/puerto no cambia la ruta ni exige aceptación de riesgo,
    // pero el estado global no debe seguir diciendo "nominal".
    if (interface_crc_errors > 0 || command_timeouts > 0) && overall_risk == RiskLevel::NOMINAL {
        overall_risk = RiskLevel::PRECAUCION;
    }

    if smart_unknown {
        if overall_risk == RiskLevel::NOMINAL {
            overall_risk = RiskLevel::PRECAUCION;
            recommended_route = RecommendedRoute::Level2FastImage;
            recommendation_code = "FAST_IMAGE_SMART_UNKNOWN".to_string();
            recommendation_headline =
                "Salud SMART desconocida: recomendado crear una imagen antes de analizar"
                    .to_string();
            recommendation_detail = "No se pudo leer telemetría SMART del disco. No se puede afirmar que la unidad esté sana; si los datos son importantes, clona primero a una imagen sectorial y trabaja sobre ella.".to_string();
        }
        requires_explicit_risk_ack = true;
    }

    let stability_summary = if smart.smart_supported {
        format!(
            "Latencia P95 {} ms · Reasignados: {} · Pendientes: {} · Timeouts: {}",
            smart.read_latency_ms_p95,
            smart.reallocated_sectors,
            smart.pending_sectors,
            smart.io_timeouts_observed
        )
    } else if smart_unknown {
        format!(
            "Salud SMART desconocida (no expuesta por el disco) · Latencia E/S P95 {} ms · Timeouts: {}",
            smart.read_latency_ms_p95, smart.io_timeouts_observed
        )
    } else {
        format!(
            "Sin telemetría SMART completa ({}) · Latencia P95 {} ms",
            interface_type_label(device_meta.interface_type),
            smart.read_latency_ms_p95
        )
    };

    Ok(TriageReport {
        session_id: session_id.to_string(),
        device_id: device_meta.device_id.clone(),
        evaluated_at: crate::util::utc_now_iso(),
        overall_risk,
        recommended_route,
        recommendation_code,
        recommendation_headline,
        recommendation_detail,
        allow_direct_logical_analysis,
        requires_explicit_risk_ack,
        bitlocker_detected,
        bitlocker_partition_offsets,
        trim_likely,
        mechanical_symptoms: smart.mechanical_symptoms,
        stability_summary,
        smart: smart.clone(),
        advisories,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::read_only::{OpenOptions, ReadOnlyBlockDevice};

    fn nominal_smart() -> SmartTelemetry {
        SmartTelemetry {
            smart_supported: true,
            temperature_c: Some(35),
            power_on_hours: Some(1200),
            reallocated_sectors: 0,
            pending_sectors: 0,
            uncorrectable_sectors: 0,
            read_latency_ms_p95: 8.0,
            io_timeouts_observed: 0,
            trim_enabled_likely: false,
            mechanical_symptoms: false,
            attributes: Vec::new(),
        }
    }

    fn device_with_mount(path: &str, size: u64, mount: Option<&str>) -> DiskDevice {
        DiskDevice {
            id: None,
            device_id: "triage-mounted-test".to_string(),
            display_name: "Disco de prueba".to_string(),
            model: "TEST".to_string(),
            serial_number: "SN-TEST".to_string(),
            interface_type: DeviceInterfaceType::SataHdd,
            capacity_bytes: size,
            sector_size: 512,
            total_sectors: size / 512,
            source_path: path.to_string(),
            is_sample_lab_image: false,
            is_read_only_verified: true,
            is_system_block_device: Some(true),
            mount_point: mount.map(str::to_string),
            read_only_access_note: None,
            source_sha256: None,
            description: "prueba de aviso de volumen montado".to_string(),
        }
    }

    #[test]
    fn mounted_source_adds_a_consistency_advisory_without_changing_route() {
        let path =
            std::env::temp_dir().join(format!("zainder-triage-mounted-{}.img", std::process::id()));
        let size = 1024 * 1024;
        std::fs::write(&path, vec![0u8; size as usize]).unwrap();
        let device = device_with_mount(&path.to_string_lossy(), size, Some("C:"));
        let mut block = ReadOnlyBlockDevice::open(
            &device.source_path,
            &OpenOptions {
                sector_size: Some(512),
                known_size_bytes: Some(size),
                session_id: "ses-triage-mounted".to_string(),
                target_label: device.display_name.clone(),
                audit_sink_to_db: false,
            },
        )
        .unwrap();

        let report =
            evaluate_level0_triage("ses-triage-mounted", &device, &mut block, &nominal_smart())
                .unwrap();
        let advisory = report
            .advisories
            .iter()
            .find(|advisory| advisory.code == "MOUNTED_VOLUME")
            .expect("el disco montado debe avisar de posibles escrituras del sistema");
        assert!(advisory.title.contains("C:"));
        assert_eq!(report.recommended_route, RecommendedRoute::Level1Logical);
        drop(block);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn unmounted_source_keeps_the_healthy_nominal_advisory() {
        let path = std::env::temp_dir().join(format!(
            "zainder-triage-unmounted-{}.img",
            std::process::id()
        ));
        let size = 1024 * 1024;
        std::fs::write(&path, vec![0u8; size as usize]).unwrap();
        let device = device_with_mount(&path.to_string_lossy(), size, None);
        let mut block = ReadOnlyBlockDevice::open(
            &device.source_path,
            &OpenOptions {
                sector_size: Some(512),
                known_size_bytes: Some(size),
                session_id: "ses-triage-unmounted".to_string(),
                target_label: device.display_name.clone(),
                audit_sink_to_db: false,
            },
        )
        .unwrap();

        let report = evaluate_level0_triage(
            "ses-triage-unmounted",
            &device,
            &mut block,
            &nominal_smart(),
        )
        .unwrap();
        assert!(report
            .advisories
            .iter()
            .any(|advisory| advisory.code == "HEALTHY_NOMINAL"));
        assert!(!report
            .advisories
            .iter()
            .any(|advisory| advisory.code == "MOUNTED_VOLUME"));
        drop(block);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn interface_errors_are_advisory_and_do_not_force_lab_referral() {
        let path = std::env::temp_dir().join(format!(
            "zainder-triage-interface-{}.img",
            std::process::id()
        ));
        let size = 1024 * 1024;
        std::fs::write(&path, vec![0u8; size as usize]).unwrap();
        let device = device_with_mount(&path.to_string_lossy(), size, None);
        let mut smart = nominal_smart();
        smart.attributes.push(SmartAttribute {
            id: 199,
            name: "UDMA_CRC_Error_Count".to_string(),
            raw_value: 9.0,
            normalized: 100,
            threshold: 0,
            status: RiskLevel::PRECAUCION,
            unit: None,
        });
        smart.attributes.push(SmartAttribute {
            id: 188,
            name: "Command_Timeout".to_string(),
            raw_value: 4.0,
            normalized: 100,
            threshold: 0,
            status: RiskLevel::PRECAUCION,
            unit: None,
        });
        let mut block = ReadOnlyBlockDevice::open(
            &device.source_path,
            &OpenOptions {
                sector_size: Some(512),
                known_size_bytes: Some(size),
                session_id: "ses-triage-interface".to_string(),
                target_label: device.display_name.clone(),
                audit_sink_to_db: false,
            },
        )
        .unwrap();

        let report =
            evaluate_level0_triage("ses-triage-interface", &device, &mut block, &smart).unwrap();
        let advisory = report
            .advisories
            .iter()
            .find(|advisory| advisory.code == "INTERFACE_ERRORS")
            .expect("los CRC/timeouts de interfaz deben avisar de cable o puerto");
        assert!(advisory.title.contains("CRC 9"));
        assert!(advisory.title.contains("4"));
        assert_eq!(report.recommended_route, RecommendedRoute::Level1Logical);
        assert_eq!(report.overall_risk, RiskLevel::PRECAUCION);
        assert!(!report.requires_explicit_risk_ack);
        assert!(!report
            .advisories
            .iter()
            .any(|advisory| advisory.code == "HEALTHY_NOMINAL"));
        drop(block);
        let _ = std::fs::remove_file(&path);
    }
}
