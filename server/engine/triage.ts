import type {
  DiskDevice,
  RecommendedRoute,
  RiskLevel,
  SmartTelemetry,
  TriageAdvisory,
  TriageReport,
} from '../../shared/contract.ts';
import {parsePartitions} from './parsers/partitionParser.ts';
import type {ReadOnlyBlockDevice} from './readOnlyDevice.ts';

export interface SimulatedBadZone {
  startLba: number;
  count: number;
  recoverableOnRetry: boolean;
  reason: string;
}

export interface DeviceHardwareProfile {
  model: string;
  serialNumber: string;
  interfaceType: DiskDevice['interfaceType'];
  smart: SmartTelemetry;
  description: string;
  simulatedBadSectors?: SimulatedBadZone[];
}

export function evaluateLevel0Triage(
  sessionId: string,
  deviceMeta: DiskDevice,
  blockDevice: ReadOnlyBlockDevice,
  smart: SmartTelemetry,
): TriageReport {
  // Level 0 inspects only partition headers & VBR signatures (no user data scan)
  const {partitions} = parsePartitions(blockDevice);
  const bitlockerPartitionOffsets = partitions
    .filter((p) => p.isEncrypted || p.filesystemType === 'BITLOCKER')
    .map((p) => p.startLba);

  const bitlockerDetected = bitlockerPartitionOffsets.length > 0;
  const trimLikely =
    smart.trimEnabledLikely ||
    deviceMeta.interfaceType === 'NVME' ||
    deviceMeta.interfaceType === 'SATA_SSD';

  const advisories: TriageAdvisory[] = [];

  // Contadores de interfaz ATA: 199 (UDMA CRC) y 188 (Command_Timeout). No son
  // daño de superficie; apuntan a cable/puerto/alimentación/puente USB.
  const smartAttributeRaw = (id: number): number => {
    const attribute = smart.attributes.find((entry) => entry.id === id);
    return attribute ? Math.max(0, Math.trunc(attribute.rawValue)) : 0;
  };
  const interfaceCrcErrors = smartAttributeRaw(199);
  const commandTimeouts = smartAttributeRaw(188);

  if (smart.mechanicalSymptoms) {
    advisories.push({
      code: 'MECH_SYMPTOMS',
      severity: 'CRITICO',
      title: 'Síntomas mecánicos detectados en la unidad',
      explanation:
        'Se registraron reintentos de cabezal, errores no corregibles o tiempos de respuesta anómalos. Seguir leyendo puede agravar el daño físico de los platos.',
    });
  }

  if (smart.pendingSectors > 0 || smart.reallocatedSectors > 0 || smart.uncorrectableSectors > 0) {
    advisories.push({
      code: 'SMART_BAD_SECTORS',
      severity: smart.pendingSectors > 16 || smart.uncorrectableSectors > 0 ? 'CRITICO' : 'PRECAUCION',
      title: `Sectores degradados en SMART (${smart.reallocatedSectors} reasignados, ${smart.pendingSectors} pendientes)`,
      explanation:
        'La unidad presenta sectores inestables. Se recomienda crear una imagen sector a sector (Nivel 2/3) antes de ejecutar un análisis lógico directo.',
    });
  }

  if (smart.ioTimeoutsObserved > 0 || smart.readLatencyMsP95 > 120) {
    advisories.push({
      code: 'IO_INSTABILITY',
      severity: 'PRECAUCION',
      title: `Inestabilidad de lectura (P95 ${smart.readLatencyMsP95} ms · ${smart.ioTimeoutsObserved} timeouts)`,
      explanation:
        'La latencia elevada indica zonas lentas o bloqueos parciales de lectura. Evita escaneos lógicos repetitivos sobre el disco original.',
    });
  }

  if (interfaceCrcErrors > 0 || commandTimeouts > 0) {
    advisories.push({
      code: 'INTERFACE_ERRORS',
      severity: 'PRECAUCION',
      title: `Errores de interfaz/cable (CRC ${interfaceCrcErrors} · timeouts de comando ${commandTimeouts})`,
      explanation:
        'Los contadores UDMA CRC y los timeouts de comando suelen indicar cable, puerto, alimentación o puente USB, no necesariamente daño en los platos. Sustituye el cable o adaptador, evita hubs y repite el triaje antes de condenar la unidad. Si además hay sectores pendientes o reasignados, trátalos como daño de media.',
    });
  }

  if (bitlockerDetected) {
    advisories.push({
      code: 'BITLOCKER_DETECTED',
      severity: 'PRECAUCION',
      title: 'Cifrado BitLocker detectado (-FVE-FS-)',
      explanation:
        'Una o más particiones muestran la firma de volumen cifrado BitLocker. Sin la clave de recuperación de 48 dígitos o la clave FVEK desbloqueada, los metadatos y archivos no pueden interpretarse en texto claro.',
    });
  }

  if (trimLikely) {
    advisories.push({
      code: 'SSD_TRIM_LIMITATION',
      severity: 'PRECAUCION',
      title: 'Almacenamiento sólido con soporte TRIM / Deallocate probable',
      explanation:
        'En unidades SSD/NVMe, el sistema operativo envía comandos TRIM al borrar archivos. El controlador puede devolver ceros en los bloques liberados; no es posible garantizar la recuperación de archivos borrados.',
    });
  }

  if (deviceMeta.mountPoint && deviceMeta.mountPoint.trim().length > 0) {
    const mount = deviceMeta.mountPoint.trim();
    advisories.push({
      code: 'MOUNTED_VOLUME',
      severity: 'PRECAUCION',
      title: `Origen montado (${mount}): posibles escrituras del sistema`,
      explanation:
        'Windows puede escribir metadatos mientras se lee el disco completo, así que la imagen o el análisis pueden capturar un estado incoherente. Para máxima coherencia, usa un bloqueador de escritura o desconecta la unidad del sistema operativo antes de clonar. La lectura de esta aplicación sigue siendo O_RDONLY.',
    });
  }

  if (advisories.length === 0) {
    advisories.push({
      code: 'HEALTHY_NOMINAL',
      severity: 'NOMINAL',
      title: 'Estado físico nominal para análisis lógico en solo lectura',
      explanation:
        'Sin sectores pendientes, timeouts ni síntomas mecánicos. Es seguro continuar al Nivel 1 en modo estricto de solo lectura.',
    });
  }

  let overallRisk: RiskLevel = 'NOMINAL';
  let recommendedRoute: RecommendedRoute = 'LEVEL_1_LOGICAL';
  let recommendationCode = 'LOGICAL_OK';
  let recommendationHeadline = 'Apto para Análisis Lógico de Solo Lectura (Nivel 1)';
  let recommendationDetail =
    'La telemetría de estabilidad es nominal. Puedes inspeccionar tablas de particiones y sistemas de archivos en modo estricto de solo lectura.';
  let allowDirectLogicalAnalysis = true;
  let requiresExplicitRiskAck = false;

  if (smart.mechanicalSymptoms || smart.uncorrectableSectors >= 10) {
    overallRisk = 'CRITICO';
    recommendedRoute = 'LEVEL_5_LAB_REFERRAL';
    recommendationCode = 'LAB_STOP';
    recommendationHeadline = 'DETENER LECTURA — Derivar a laboratorio especializado (Nivel 5)';
    recommendationDetail =
      'Los síntomas mecánicos y errores no corregibles indican riesgo alto de fallo irreversible. Desconecta la unidad y evita cualquier análisis lógico o imagen por software convencional.';
    allowDirectLogicalAnalysis = false;
    requiresExplicitRiskAck = true;
  } else if (
    smart.pendingSectors > 8 ||
    smart.ioTimeoutsObserved >= 2 ||
    smart.readLatencyMsP95 > 200
  ) {
    overallRisk = 'CRITICO';
    recommendedRoute = 'LEVEL_3_DEEP_IMAGE';
    recommendationCode = 'DEEP_IMAGE_BAD_SECTORS';
    recommendationHeadline = 'Recomendado: Imagen profunda con reintentos (Nivel 3) antes de analizar';
    recommendationDetail =
      'Se detectaron sectores pendientes y timeouts de E/S. Analizar directamente el origen puede forzar reasignaciones o cuelgues. Realiza primero una imagen sectorial en un destino sano.';
    allowDirectLogicalAnalysis = true;
    requiresExplicitRiskAck = true;
  } else if (
    smart.reallocatedSectors > 0 ||
    smart.pendingSectors > 0 ||
    smart.readLatencyMsP95 > 80
  ) {
    overallRisk = 'PRECAUCION';
    recommendedRoute = 'LEVEL_2_FAST_IMAGE';
    recommendationCode = 'FAST_IMAGE';
    recommendationHeadline = 'Recomendado: Imagen rápida con mapa de sectores (Nivel 2) antes de analizar';
    recommendationDetail =
      'Existen indicios tempranos de desgaste. Se aconseja clonar primero a imagen en disco sano antes de recorrer estructuras lógicas.';
    allowDirectLogicalAnalysis = true;
    requiresExplicitRiskAck = true;
  }

  // Un aviso de cable/puerto no cambia la ruta ni exige aceptación de riesgo,
  // pero el estado global no debe seguir diciendo "nominal".
  if ((interfaceCrcErrors > 0 || commandTimeouts > 0) && overallRisk === 'NOMINAL') {
    overallRisk = 'PRECAUCION';
  }

  const stabilitySummary = smart.smartSupported
    ? `Latencia P95 ${smart.readLatencyMsP95} ms · Reasignados: ${smart.reallocatedSectors} · Pendientes: ${smart.pendingSectors} · Timeouts: ${smart.ioTimeoutsObserved}`
    : `Sin telemetría SMART completa (${deviceMeta.interfaceType}) · Latencia P95 ${smart.readLatencyMsP95} ms`;

  return {
    sessionId,
    deviceId: deviceMeta.deviceId,
    evaluatedAt: new Date().toISOString(),
    overallRisk,
    recommendedRoute,
    recommendationCode,
    recommendationHeadline,
    recommendationDetail,
    allowDirectLogicalAnalysis,
    requiresExplicitRiskAck,
    bitlockerDetected,
    bitlockerPartitionOffsets,
    trimLikely,
    mechanicalSymptoms: smart.mechanicalSymptoms,
    stabilitySummary,
    smart,
    advisories,
  };
}
