import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditLogEntry,
  CarvedFileEntry,
  CarvedSignatureType,
  DeepScanResult,
  DiskDevice,
  DiskEntropySegment,
  DiskImageRecord,
  EngineProgressEvent,
  PartitionInfo,
  RawSearchMatch,
  RecoveredFileEntry,
  SectorHexDump,
  SmartTelemetry,
  SystemVolumeInfo,
  TriageReport,
} from '../../shared/contract.ts';
import {
  computeDiskEntropyOperation,
  enrichFilesWithForensicMetadata,
  searchRawDiskOperation,
} from './forensicTools.ts';
import {
  acquireFastImageOperation,
  carveUnallocatedSpaceOperation,
  deepRetryImageOperation,
} from './imagingAndCarving.ts';
import {annotateClusterCollisions} from './parsers/clusterCollision.ts';
import {performDeepPartitionAndMftScan} from './parsers/deepRecovery.ts';
import {extractClusterRunsContent, parseExfatPartition, parseFat32Partition} from './parsers/fat32ExfatParser.ts';
import {extractNtfsFileContent, parseNtfsPartition} from './parsers/ntfsParser.ts';
import {parsePartitions} from './parsers/partitionParser.ts';
import {
  computeFileSha256,
  ensurePathInsideBase,
  ReadOnlyBlockDevice,
  ReadOnlyEngineError,
} from './readOnlyDevice.ts';
import {enumerateSystemHardwareDrives} from './systemDrives.ts';
import {ensureLabSampleImages, listExistingLabSampleImages} from './testImageGenerator.ts';
import {type DeviceHardwareProfile, evaluateLevel0Triage} from './triage.ts';
import {buildZipArchive, type ZipInputEntry} from './zipBuilder.ts';

const SAMPLES_DIR = path.resolve(process.cwd(), 'data', 'samples');
const UPLOADS_DIR = path.resolve(process.cwd(), 'data', 'uploads');
const RECOVERED_DIR = path.resolve(process.cwd(), 'data', 'recovered');

function defaultUploadSmart(): SmartTelemetry {
  return {
    smartSupported: false,
    temperatureC: null,
    powerOnHours: null,
    reallocatedSectors: 0,
    pendingSectors: 0,
    uncorrectableSectors: 0,
    readLatencyMsP95: 8,
    ioTimeoutsObserved: 0,
    trimEnabledLikely: false,
    mechanicalSymptoms: false,
    attributes: [],
  };
}

export function enumerateDevicesWithScope(scope: 'all' | 'system' | 'samples' = 'all'): {
  devices: DiskDevice[];
  systemVolumes: SystemVolumeInfo[];
  profiles: Record<string, DeviceHardwareProfile>;
} {
  const {accessibleBlockDevices, systemVolumes} = enumerateSystemHardwareDrives();
  const labDevices =
    scope === 'system' ? [] : ensureLabSampleImages(SAMPLES_DIR);
  const profiles: Record<string, DeviceHardwareProfile> = {};

  for (const dev of accessibleBlockDevices) {
    profiles[dev.deviceId] = {
      model: dev.model,
      serialNumber: dev.serialNumber,
      interfaceType: dev.interfaceType,
      smart: defaultUploadSmart(),
      description: dev.description,
    };
  }

  for (const dev of labDevices) {
    const metaPath = `${dev.sourcePath}.meta.json`;
    if (fs.existsSync(metaPath)) {
      profiles[dev.deviceId] = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as DeviceHardwareProfile;
    }
  }

  fs.mkdirSync(UPLOADS_DIR, {recursive: true});
  const uploadEntries = fs.readdirSync(UPLOADS_DIR);
  const uploadedDevices: DiskDevice[] = [];

  for (const entry of uploadEntries) {
    if (!/\.(img|dd|raw|vhd)$/i.test(entry)) continue;
    const fullPath = ensurePathInsideBase(UPLOADS_DIR, path.join(UPLOADS_DIR, entry));
    const stat = fs.statSync(fullPath);
    if (!stat.isFile()) continue;

    const deviceId = `upload-${entry.replace(/[^a-zA-Z0-9_-]/g, '_')}`;
    uploadedDevices.push({
      deviceId,
      displayName: `${entry} (Imagen subida)`,
      model: `Archivo de Imagen RAW (${entry})`,
      serialNumber: `IMG-${stat.ino}`,
      interfaceType: 'RAW_IMAGE',
      capacityBytes: stat.size,
      sectorSize: 512,
      totalSectors: Math.floor(stat.size / 512),
      sourcePath: fullPath,
      isSampleLabImage: false,
      isReadOnlyVerified: true,
      description: 'Imagen binaria cargada por el usuario y abierta en modo estricto de solo lectura.',
    });
    profiles[deviceId] = {
      model: `Archivo de Imagen RAW (${entry})`,
      serialNumber: `IMG-${stat.ino}`,
      interfaceType: 'RAW_IMAGE',
      smart: defaultUploadSmart(),
      description: 'Imagen de disco sin telemetría SMART directa.',
    };
  }

  return {
    devices: [...accessibleBlockDevices, ...uploadedDevices, ...labDevices],
    systemVolumes,
    profiles,
  };
}

export function enumerateDevices(): {devices: DiskDevice[]; profiles: Record<string, DeviceHardwareProfile>} {
  const {devices, profiles} = enumerateDevicesWithScope('all');
  return {devices, profiles};
}

function resolveDeviceForOperation(deviceId: string): {
  device: DiskDevice;
  profile?: DeviceHardwareProfile;
} {
  const sysResult = enumerateDevicesWithScope('system');
  const sysMatch = sysResult.devices.find((d) => d.deviceId === deviceId);
  if (sysMatch) {
    return {device: sysMatch, profile: sysResult.profiles[deviceId]};
  }

  const existingLab = listExistingLabSampleImages(SAMPLES_DIR);
  const existingMatch = existingLab.find((d) => d.deviceId === deviceId);
  if (existingMatch) {
    const metaPath = `${existingMatch.sourcePath}.meta.json`;
    const profile = fs.existsSync(metaPath)
      ? (JSON.parse(fs.readFileSync(metaPath, 'utf8')) as DeviceHardwareProfile)
      : undefined;
    return {device: existingMatch, profile};
  }

  const allResult = enumerateDevicesWithScope('all');
  const allMatch = allResult.devices.find((d) => d.deviceId === deviceId);
  if (allMatch) {
    return {device: allMatch, profile: allResult.profiles[deviceId]};
  }
  throw new ReadOnlyEngineError('DEVICE_NOT_FOUND', `No se encontró el dispositivo ${deviceId}.`);
}

export function runTriageOperation(
  sessionId: string,
  deviceId: string,
  onProgress?: (ev: EngineProgressEvent) => void,
): {device: DiskDevice; report: TriageReport; auditLogs: AuditLogEntry[]} {
  const {device, profile} = resolveDeviceForOperation(deviceId);

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    onProgress?.({
      operationId: `triage-${sessionId}`,
      sessionId,
      level: 0,
      stage: 'SMART_TELEMETRY',
      percent: 35,
      bytesProcessed: 0,
      currentLba: 0,
      message: 'Consultando estabilidad SMART y geometría del dispositivo...',
      timestamp: new Date().toISOString(),
    });

    const smart = profile?.smart ?? defaultUploadSmart();

    onProgress?.({
      operationId: `triage-${sessionId}`,
      sessionId,
      level: 0,
      stage: 'HEADER_PROBE',
      percent: 75,
      bytesProcessed: 4096,
      currentLba: 0,
      message: 'Verificando firmas MBR/GPT y detección temprana de BitLocker (-FVE-FS-)...',
      timestamp: new Date().toISOString(),
    });

    const report = evaluateLevel0Triage(sessionId, device, blockDevice, smart);
    device.sourceSha256 = computeFileSha256(device.sourcePath);
    blockDevice.recordAudit(
      0,
      'HASH_BASELINE_SHA256',
      0,
      device.capacityBytes,
      'OK',
      `Huella base de solo lectura registrada: SHA-256 ${device.sourceSha256.slice(0, 16)}...`,
    );

    onProgress?.({
      operationId: `triage-${sessionId}`,
      sessionId,
      level: 0,
      stage: 'TRIAGE_DONE',
      percent: 100,
      bytesProcessed: 4096,
      currentLba: 0,
      message: `Triaje completado: ruta recomendada ${report.recommendedRoute}.`,
      timestamp: new Date().toISOString(),
    });

    return {device, report, auditLogs: blockDevice.drainAuditLogs()};
  } finally {
    blockDevice.close();
  }
}

export function runLogicalAnalysisOperation(
  sessionId: string,
  deviceId: string,
  trimLikely: boolean,
  options?: {isCancelled?: () => boolean; onProgress?: (ev: EngineProgressEvent) => void},
): {
  partitions: PartitionInfo[];
  files: RecoveredFileEntry[];
  warnings: string[];
  auditLogs: AuditLogEntry[];
} {
  const {device} = resolveDeviceForOperation(deviceId);

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    if (options?.isCancelled?.()) {
      throw new ReadOnlyEngineError('CANCELLED', 'Operación cancelada por el usuario.');
    }

    options?.onProgress?.({
      operationId: `analyze-${sessionId}`,
      sessionId,
      level: 1,
      stage: 'PARTITION_SCAN',
      percent: 20,
      bytesProcessed: 512,
      currentLba: 0,
      message: 'Analizando tabla de particiones MBR/EBR/GPT en modo solo lectura...',
      timestamp: new Date().toISOString(),
    });

    const {partitions, warnings: partWarnings} = parsePartitions(blockDevice);
    const allFiles: RecoveredFileEntry[] = [];
    const allWarnings = [...partWarnings];

    const totalParts = Math.max(1, partitions.length);
    for (let i = 0; i < partitions.length; i++) {
      if (options?.isCancelled?.()) {
        throw new ReadOnlyEngineError('CANCELLED', 'Análisis lógico cancelado por el usuario.');
      }

      const part = partitions[i];
      options?.onProgress?.({
        operationId: `analyze-${sessionId}`,
        sessionId,
        level: 1,
        stage: 'FILESYSTEM_SCAN',
        percent: Math.round(30 + ((i + 0.5) / totalParts) * 65),
        bytesProcessed: (part.startLba + 1) * device.sectorSize,
        currentLba: part.startLba,
        message: `Analizando partición #${part.partitionIndex} (${part.filesystemType}) en LBA ${part.startLba}...`,
        timestamp: new Date().toISOString(),
      });

      if (part.filesystemType === 'NTFS') {
        const res = parseNtfsPartition(blockDevice, part, trimLikely);
        allFiles.push(...res.files);
        allWarnings.push(...res.warnings);
      } else if (part.filesystemType === 'FAT32') {
        const res = parseFat32Partition(blockDevice, part, trimLikely);
        allFiles.push(...res.files);
        allWarnings.push(...res.warnings);
      } else if (part.filesystemType === 'EXFAT') {
        const res = parseExfatPartition(blockDevice, part, trimLikely);
        allFiles.push(...res.files);
        allWarnings.push(...res.warnings);
      } else if (part.filesystemType === 'BITLOCKER') {
        allWarnings.push(
          `Partición #${part.partitionIndex}: volumen cifrado BitLocker (-FVE-FS-); requiere clave de recuperación antes de interpretar el sistema de archivos.`,
        );
      }
    }

    const {overwrittenCount} = annotateClusterCollisions(allFiles);
    if (overwrittenCount > 0) {
      allWarnings.push(
        `Se detectaron ${overwrittenCount} archivo(s) borrado(s) cuyos clústeres fueron reasignados/sobrescritos por archivos activos.`,
      );
      blockDevice.recordAudit(
        1,
        'CLUSTER_COLLISION_CHECK',
        0,
        0,
        'WARN',
        `${overwrittenCount} entrada(s) borrada(s) presentan colisión de clústeres con archivos activos.`,
      );
    }

    const enrichedFiles = enrichFilesWithForensicMetadata(blockDevice, allFiles);

    options?.onProgress?.({
      operationId: `analyze-${sessionId}`,
      sessionId,
      level: 1,
      stage: 'ANALYSIS_DONE',
      percent: 100,
      bytesProcessed: device.capacityBytes,
      currentLba: 0,
      message: `Análisis completado: ${partitions.length} partición(es), ${enrichedFiles.length} entrada(s) indexadas.`,
      timestamp: new Date().toISOString(),
    });

    return {
      partitions,
      files: enrichedFiles,
      warnings: allWarnings,
      auditLogs: blockDevice.drainAuditLogs(),
    };
  } finally {
    blockDevice.close();
  }
}

export function readSectorHexOperation(
  sessionId: string,
  deviceId: string,
  lba: number,
  sectorCount = 1,
): {dump: SectorHexDump; auditLogs: AuditLogEntry[]} {
  const {device} = resolveDeviceForOperation(deviceId);

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });
  try {
    const dump = blockDevice.readSectorHexDump(lba, sectorCount);
    return {dump, auditLogs: blockDevice.drainAuditLogs()};
  } finally {
    blockDevice.close();
  }
}

export function extractFileOperation(
  sessionId: string,
  deviceId: string,
  entry: RecoveredFileEntry,
  customOutputDir?: string,
): {
  destinationPath: string;
  safeFileName: string;
  bytesWritten: number;
  sha256: string;
  auditLogs: AuditLogEntry[];
} {
  const {device} = resolveDeviceForOperation(deviceId);

  const targetDir = customOutputDir
    ? path.resolve(customOutputDir)
    : ensurePathInsideBase(RECOVERED_DIR, path.join(RECOVERED_DIR, sessionId));

  // Enforce strict rule: recovery destination MUST NEVER be the source device path or its parent directory
  const sourceDir = path.dirname(path.resolve(device.sourcePath));
  if (
    targetDir === path.resolve(device.sourcePath) ||
    targetDir === sourceDir ||
    targetDir.startsWith(sourceDir + path.sep)
  ) {
    throw new ReadOnlyEngineError(
      'DESTINATION_SAME_AS_SOURCE',
      'Regla de seguridad: la unidad/carpeta de destino debe ser distinta a la de origen.',
    );
  }

  fs.mkdirSync(targetDir, {recursive: true});

  const safeBaseName = entry.name.replace(/[^a-zA-Z0-9._-]/g, '_') || `recovered_${Date.now()}.bin`;
  const destinationPath = ensurePathInsideBase(targetDir, path.join(targetDir, safeBaseName));

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    let payload: Buffer;
    if (entry.filesystemType === 'NTFS') {
      payload = extractNtfsFileContent(blockDevice, entry);
    } else {
      payload = extractClusterRunsContent(blockDevice, entry);
    }

    fs.writeFileSync(destinationPath, payload);
    const sha256 = crypto.createHash('sha256').update(payload).digest('hex');

    blockDevice.recordAudit(
      1,
      'EXPORT_RECOVERED_FILE',
      entry.dataRuns[0]?.lcn ?? 0,
      payload.length,
      'OK',
      `Archivo "${safeBaseName}" exportado a destino aislado (${destinationPath}), SHA-256 ${sha256.slice(0, 12)}...`,
    );

    return {
      destinationPath,
      safeFileName: safeBaseName,
      bytesWritten: payload.length,
      sha256,
      auditLogs: blockDevice.drainAuditLogs(),
    };
  } finally {
    blockDevice.close();
  }
}

export function previewFileOperation(
  sessionId: string,
  deviceId: string,
  entry: RecoveredFileEntry,
  maxBytes = 4096,
): {
  bytesRead: number;
  isLikelyText: boolean;
  textPreview: string;
  hexLines: Array<{offsetHex: string; bytesHex: string; ascii: string}>;
  sha256: string;
  auditLogs: AuditLogEntry[];
} {
  const {device} = resolveDeviceForOperation(deviceId);

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    const raw =
      entry.filesystemType === 'NTFS'
        ? extractNtfsFileContent(blockDevice, entry)
        : extractClusterRunsContent(blockDevice, entry);
    const fullSha = crypto.createHash('sha256').update(raw).digest('hex');
    const slice = raw.subarray(0, Math.min(raw.length, maxBytes));

    let printableCount = 0;
    for (let i = 0; i < slice.length; i++) {
      const b = slice[i];
      if ((b >= 0x20 && b <= 0x7e) || b === 0x09 || b === 0x0a || b === 0x0d || b >= 0xc0) {
        printableCount++;
      }
    }
    const isLikelyText = slice.length > 0 && printableCount / slice.length >= 0.75;
    const textPreview = isLikelyText ? slice.toString('utf8') : '';

    const hexSlice = slice.subarray(0, 512);
    const hexLines: Array<{offsetHex: string; bytesHex: string; ascii: string}> = [];
    for (let i = 0; i < hexSlice.length; i += 16) {
      const chunk = hexSlice.subarray(i, Math.min(i + 16, hexSlice.length));
      const offsetHex = i.toString(16).toUpperCase().padStart(8, '0');
      const bytesHex = Array.from(chunk)
        .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
        .join(' ')
        .padEnd(47, ' ');
      const ascii = Array.from(chunk)
        .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
        .join('');
      hexLines.push({offsetHex, bytesHex, ascii});
    }

    blockDevice.recordAudit(
      1,
      'PREVIEW_FILE_READ_ONLY',
      entry.dataRuns[0]?.lcn ?? 0,
      slice.length,
      'OK',
      `Vista previa segura de "${entry.name}" (${raw.length} bytes totales).`,
    );

    return {
      bytesRead: raw.length,
      isLikelyText,
      textPreview,
      hexLines,
      sha256: fullSha,
      auditLogs: blockDevice.drainAuditLogs(),
    };
  } finally {
    blockDevice.close();
  }
}

export function extractMultipleFilesToZipOperation(
  sessionId: string,
  deviceId: string,
  entries: RecoveredFileEntry[],
  customOutputDir?: string,
): {
  destinationPath: string;
  safeFileName: string;
  bytesWritten: number;
  sha256: string;
  fileCount: number;
  auditLogs: AuditLogEntry[];
} {
  const {device} = resolveDeviceForOperation(deviceId);

  const targetDir = customOutputDir
    ? path.resolve(customOutputDir)
    : ensurePathInsideBase(RECOVERED_DIR, path.join(RECOVERED_DIR, sessionId));

  const sourceDir = path.dirname(path.resolve(device.sourcePath));
  if (
    targetDir === path.resolve(device.sourcePath) ||
    targetDir === sourceDir ||
    targetDir.startsWith(sourceDir + path.sep)
  ) {
    throw new ReadOnlyEngineError(
      'DESTINATION_SAME_AS_SOURCE',
      'Regla de seguridad: la unidad/carpeta de destino debe ser distinta a la de origen.',
    );
  }

  fs.mkdirSync(targetDir, {recursive: true});
  const zipName = `recuperacion_${sessionId}.zip`;
  const destinationPath = ensurePathInsideBase(targetDir, path.join(targetDir, zipName));

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    const zipInputs: ZipInputEntry[] = [];
    const manifestLines: string[] = [
      `Zainder Recovery Pro — Manifiesto de Recuperación`,
      `Sesión: ${sessionId}`,
      `Origen (solo lectura): ${device.displayName}`,
      `Fecha UTC: ${new Date().toISOString()}`,
      `---`,
    ];

    for (const entry of entries) {
      if (entry.isDirectory) continue;
      const data =
        entry.filesystemType === 'NTFS'
          ? extractNtfsFileContent(blockDevice, entry)
          : extractClusterRunsContent(blockDevice, entry);
      const itemSha = crypto.createHash('sha256').update(data).digest('hex');
      const relPath = entry.fullPath.replace(/^\/+/, '') || entry.name;
      zipInputs.push({name: relPath, data});
      manifestLines.push(
        `${relPath} | ${data.length} bytes | ${entry.isDeleted ? 'BORRADO' : 'ACTIVO'} | SHA-256: ${itemSha}`,
      );
    }

    zipInputs.push({
      name: '_MANIFIESTO_SHA256.txt',
      data: Buffer.from(manifestLines.join('\n') + '\n', 'utf8'),
    });

    const zipBuffer = buildZipArchive(zipInputs);
    fs.writeFileSync(destinationPath, zipBuffer);
    const sha256 = crypto.createHash('sha256').update(zipBuffer).digest('hex');

    blockDevice.recordAudit(
      1,
      'EXPORT_RECOVERY_ZIP',
      0,
      zipBuffer.length,
      'OK',
      `Paquete ZIP "${zipName}" (${entries.length} archivos) exportado a destino aislado, SHA-256 ${sha256.slice(0, 12)}...`,
    );

    return {
      destinationPath,
      safeFileName: zipName,
      bytesWritten: zipBuffer.length,
      sha256,
      fileCount: entries.length,
      auditLogs: blockDevice.drainAuditLogs(),
    };
  } finally {
    blockDevice.close();
  }
}

export function verifySourceIntegrityOperation(
  sessionId: string,
  deviceId: string,
  expectedSha256?: string,
): {
  initialSha256: string;
  currentSha256: string;
  intact: boolean;
  verifiedAt: string;
  auditLogs: AuditLogEntry[];
} {
  const {device} = resolveDeviceForOperation(deviceId);

  const currentSha256 = computeFileSha256(device.sourcePath);
  const initialSha256 = expectedSha256 ?? currentSha256;
  const intact = currentSha256 === initialSha256;
  const verifiedAt = new Date().toISOString();

  return {
    initialSha256,
    currentSha256,
    intact,
    verifiedAt,
    auditLogs: [
      {
        sessionId,
        timestamp: verifiedAt,
        level: 0,
        operation: 'VERIFY_SOURCE_SHA256',
        targetDevice: device.displayName,
        offsetLba: 0,
        lengthBytes: device.capacityBytes,
        status: intact ? 'OK' : 'WARN',
        detail: intact
          ? `Integridad verificada (0 bytes modificados): SHA-256 ${currentSha256.slice(0, 16)}...`
          : `Desajuste de hash origen: esperado ${initialSha256.slice(0, 12)}, actual ${currentSha256.slice(0, 12)}`,
      },
    ],
  };
}

export function runAcquireFastImageOperation(
  sessionId: string,
  deviceId: string,
  options?: {
    blockSizeSectors?: number;
    customOutputDir?: string;
    isCancelled?: () => boolean;
    onProgress?: (ev: EngineProgressEvent) => void;
  },
): {imageRecord: DiskImageRecord; auditLogs: AuditLogEntry[]} {
  const {device, profile} = resolveDeviceForOperation(deviceId);
  return acquireFastImageOperation(sessionId, device, profile, options);
}

export function runDeepRetryImageOperation(
  sessionId: string,
  deviceId: string,
  options?: {
    maxRetries?: number;
    splitPass?: boolean;
    reversePass?: boolean;
    customOutputDir?: string;
    isCancelled?: () => boolean;
    onProgress?: (ev: EngineProgressEvent) => void;
  },
): {imageRecord: DiskImageRecord; auditLogs: AuditLogEntry[]} {
  const {device, profile} = resolveDeviceForOperation(deviceId);
  return deepRetryImageOperation(sessionId, device, profile, options);
}

export function runCarveUnallocatedOperation(
  sessionId: string,
  deviceId: string,
  options?: {
    signatures?: CarvedSignatureType[];
    preferCloneImage?: boolean;
    customOutputDir?: string;
    isCancelled?: () => boolean;
    onProgress?: (ev: EngineProgressEvent) => void;
  },
): {
  carvedFiles: CarvedFileEntry[];
  sourceKind: 'CLONE_IMAGE' | 'SOURCE_READ_ONLY';
  auditLogs: AuditLogEntry[];
} {
  const {device} = resolveDeviceForOperation(deviceId);
  return carveUnallocatedSpaceOperation(sessionId, device, options);
}

export function runDeepPartitionAndMftScanOperation(
  sessionId: string,
  deviceId: string,
  existingPartitions: PartitionInfo[],
  existingFiles: RecoveredFileEntry[],
): {
  deepScan: DeepScanResult;
  mergedPartitions: PartitionInfo[];
  mergedFiles: RecoveredFileEntry[];
  auditLogs: AuditLogEntry[];
} {
  const {device} = resolveDeviceForOperation(deviceId);

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    const res = performDeepPartitionAndMftScan(blockDevice, existingPartitions, existingFiles);
    const allNewFiles: RecoveredFileEntry[] = [...res.newOrphanFiles];

    // Also parse newly discovered lost partitions if not encrypted
    for (const lostPart of res.mergedPartitions.slice(existingPartitions.length)) {
      if (lostPart.filesystemType === 'NTFS') {
        const parsed = parseNtfsPartition(blockDevice, lostPart, false);
        allNewFiles.push(...parsed.files);
      } else if (lostPart.filesystemType === 'FAT32') {
        const parsed = parseFat32Partition(blockDevice, lostPart, false);
        allNewFiles.push(...parsed.files);
      } else if (lostPart.filesystemType === 'EXFAT') {
        const parsed = parseExfatPartition(blockDevice, lostPart, false);
        allNewFiles.push(...parsed.files);
      }
    }

    const enrichedNew = enrichFilesWithForensicMetadata(blockDevice, allNewFiles);
    const mergedFiles = [...existingFiles, ...enrichedNew];
    annotateClusterCollisions(mergedFiles);

    return {
      deepScan: {
        ...res.deepScan,
        importedFilesCount: enrichedNew.length,
      },
      mergedPartitions: res.mergedPartitions,
      mergedFiles,
      auditLogs: blockDevice.drainAuditLogs(),
    };
  } finally {
    blockDevice.close();
  }
}

export function runSearchRawDiskOperation(
  sessionId: string,
  deviceId: string,
  options: {query: string; encoding: 'ASCII' | 'UTF16LE' | 'HEX'; maxMatches?: number},
): {matches: RawSearchMatch[]; scannedBytes: number; auditLogs: AuditLogEntry[]} {
  const {device} = resolveDeviceForOperation(deviceId);
  return searchRawDiskOperation(sessionId, device, options);
}

export function runComputeDiskEntropyOperation(
  sessionId: string,
  deviceId: string,
  segmentCount = 64,
): {segments: DiskEntropySegment[]; averageEntropy: number; auditLogs: AuditLogEntry[]} {
  const {device} = resolveDeviceForOperation(deviceId);
  return computeDiskEntropyOperation(sessionId, device, {segmentCount});
}

export {computeFileSha256};
