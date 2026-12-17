import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditLogEntry,
  CarvedFileEntry,
  CarvedSignatureType,
  DiskDevice,
  DiskImageRecord,
  EngineProgressEvent,
  SectorMapRun,
  SectorRunStatus,
} from '../../shared/contract.ts';
import {
  computeFileSha256,
  ensurePathInsideBase,
  ReadOnlyBlockDevice,
  ReadOnlyEngineError,
} from './readOnlyDevice.ts';
import type {DeviceHardwareProfile, SimulatedBadZone} from './triage.ts';
import {buildZipArchive, type ZipInputEntry} from './zipBuilder.ts';

const IMAGES_DIR = path.resolve(process.cwd(), 'data', 'images');
const CARVED_DIR = path.resolve(process.cwd(), 'data', 'carved');

function assertDestinationDistinctFromSource(targetDir: string, sourcePath: string): void {
  const resolvedSource = path.resolve(sourcePath);
  const sourceDir = path.dirname(resolvedSource);
  if (
    targetDir === resolvedSource ||
    targetDir === sourceDir ||
    targetDir.startsWith(sourceDir + path.sep)
  ) {
    throw new ReadOnlyEngineError(
      'DESTINATION_SAME_AS_SOURCE',
      'Regla de seguridad: el directorio de destino debe ser independiente al dispositivo origen.',
    );
  }
}

function coalesceRuns(runs: SectorMapRun[]): SectorMapRun[] {
  const out: SectorMapRun[] = [];
  for (const r of runs) {
    if (r.sectorCount <= 0) continue;
    const prev = out[out.length - 1];
    if (
      prev &&
      prev.startLba + prev.sectorCount === r.startLba &&
      prev.status === r.status &&
      prev.lastError === r.lastError
    ) {
      prev.sectorCount += r.sectorCount;
      prev.attempts = Math.max(prev.attempts, r.attempts);
    } else {
      out.push({...r});
    }
  }
  return out;
}

function countSectorStats(runs: SectorMapRun[]): {
  recoveredSectors: number;
  pendingSectors: number;
  badSectors: number;
  trimZeroSectors: number;
} {
  let recoveredSectors = 0;
  let pendingSectors = 0;
  let badSectors = 0;
  let trimZeroSectors = 0;
  for (const r of runs) {
    if (r.status === 'RECOVERED') recoveredSectors += r.sectorCount;
    else if (r.status === 'PENDING') pendingSectors += r.sectorCount;
    else if (r.status === 'BAD_SECTOR') badSectors += r.sectorCount;
    else if (r.status === 'TRIM_ZERO') trimZeroSectors += r.sectorCount;
  }
  return {recoveredSectors, pendingSectors, badSectors, trimZeroSectors};
}

function findOverlappingBadZone(
  lbaStart: number,
  sectorCount: number,
  zones: SimulatedBadZone[],
): SimulatedBadZone | undefined {
  const lbaEnd = lbaStart + sectorCount - 1;
  return zones.find((z) => {
    const zEnd = z.startLba + z.count - 1;
    return lbaStart <= zEnd && lbaEnd >= z.startLba;
  });
}

function isAllZero(buf: Buffer): boolean {
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] !== 0) return false;
  }
  return buf.length > 0;
}

export function acquireFastImageOperation(
  sessionId: string,
  device: DiskDevice,
  profile: DeviceHardwareProfile | undefined,
  options?: {
    blockSizeSectors?: number;
    customOutputDir?: string;
    isCancelled?: () => boolean;
    onProgress?: (ev: EngineProgressEvent) => void;
  },
): {
  imageRecord: DiskImageRecord;
  auditLogs: AuditLogEntry[];
} {
  const startMs = Date.now();
  const blockSizeSectors = Math.max(8, Math.min(256, options?.blockSizeSectors ?? 64));
  const targetDir = options?.customOutputDir
    ? path.resolve(options.customOutputDir)
    : ensurePathInsideBase(IMAGES_DIR, path.join(IMAGES_DIR, sessionId));

  assertDestinationDistinctFromSource(targetDir, device.sourcePath);
  fs.mkdirSync(targetDir, {recursive: true});

  const imageFileName = 'imagen_sector_guard.img';
  const mapFileName = 'imagen_sector_guard.map.json';
  const imagePath = ensurePathInsideBase(targetDir, path.join(targetDir, imageFileName));
  const mapPath = ensurePathInsideBase(targetDir, path.join(targetDir, mapFileName));

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  const outFd = fs.openSync(imagePath, 'w');
  const rawRuns: SectorMapRun[] = [];
  const badZones = profile?.simulatedBadSectors ?? [];
  const isSsd =
    device.interfaceType === 'NVME' ||
    device.interfaceType === 'SATA_SSD' ||
    Boolean(profile?.smart.trimEnabledLikely);

  try {
    const totalSectors = blockDevice.totalSectors;
    let lba = 0;
    let lastEmitPct = -10;

    while (lba < totalSectors) {
      if (options?.isCancelled?.()) {
        throw new ReadOnlyEngineError('CANCELLED', 'Creación de imagen rápida cancelada por el usuario.');
      }

      const count = Math.min(blockSizeSectors, totalSectors - lba);
      const byteOffset = lba * device.sectorSize;
      const badHit = findOverlappingBadZone(lba, count, badZones);

      if (badHit) {
        // Level 2 fast-forward policy: do NOT stall on bad/slow zone; zero-fill & log in sector map
        const zeros = Buffer.alloc(count * device.sectorSize);
        fs.writeSync(outFd, zeros, 0, zeros.length, byteOffset);
        const status: SectorRunStatus = badHit.recoverableOnRetry ? 'PENDING' : 'BAD_SECTOR';
        rawRuns.push({
          startLba: lba,
          sectorCount: count,
          status,
          attempts: 1,
          lastError: badHit.reason,
        });
        blockDevice.recordAudit(
          2,
          'FAST_IMAGE_SKIP_ZONE',
          lba,
          zeros.length,
          'WARN',
          `Bloque LBA ${lba}..${lba + count - 1} omitido en pasada rápida Nivel 2 (${status}): ${badHit.reason}`,
        );
      } else {
        const data = blockDevice.readSectors(lba, count, 'FAST_IMAGE_READ', 2);
        if (data.length > 0) {
          fs.writeSync(outFd, data, 0, data.length, byteOffset);
        }
        const status: SectorRunStatus = isSsd && isAllZero(data) ? 'TRIM_ZERO' : 'RECOVERED';
        rawRuns.push({
          startLba: lba,
          sectorCount: count,
          status,
          attempts: 1,
        });
      }

      lba += count;
      const pct = Math.min(95, Math.round((lba / Math.max(1, totalSectors)) * 90));
      if (pct - lastEmitPct >= 10) {
        lastEmitPct = pct;
        options?.onProgress?.({
          operationId: `img-fast-${sessionId}`,
          sessionId,
          level: 2,
          stage: 'FAST_FORWARD',
          percent: pct,
          bytesProcessed: lba * device.sectorSize,
          currentLba: lba,
          message: `Nivel 2 · Copiando LBA ${lba}/${totalSectors} en modo solo lectura...`,
          timestamp: new Date().toISOString(),
        });
      }
    }
  } finally {
    fs.closeSync(outFd);
    blockDevice.close();
  }

  const runs = coalesceRuns(rawRuns);
  const stats = countSectorStats(runs);
  const sourceSha256 = device.sourceSha256 ?? computeFileSha256(device.sourcePath);
  const imageSha256 = computeFileSha256(imagePath);
  const now = new Date().toISOString();

  const record: DiskImageRecord = {
    sessionId,
    mode: 'LEVEL_2_FAST',
    sourceDeviceId: device.deviceId,
    imagePath,
    imageFileName,
    mapFileName,
    totalSectors: Math.floor(device.capacityBytes / device.sectorSize),
    sectorSize: device.sectorSize,
    blockSizeSectors,
    ...stats,
    passesCompleted: ['FAST_FORWARD'],
    sourceSha256,
    imageSha256,
    sha256Match: sourceSha256 === imageSha256,
    durationMs: Date.now() - startMs,
    createdAt: now,
    updatedAt: now,
    imageDownloadUrl: `/api/images/${encodeURIComponent(sessionId)}/${encodeURIComponent(imageFileName)}`,
    mapDownloadUrl: `/api/images/${encodeURIComponent(sessionId)}/${encodeURIComponent(mapFileName)}`,
    runs,
  };

  fs.writeFileSync(mapPath, JSON.stringify(record, null, 2), 'utf8');

  auditLogs.push({
    sessionId,
    timestamp: now,
    level: 2,
    operation: 'EXPORT_SECTOR_IMAGE',
    targetDevice: device.displayName,
    offsetLba: 0,
    lengthBytes: device.capacityBytes,
    status: stats.pendingSectors + stats.badSectors > 0 ? 'WARN' : 'OK',
    detail: `Imagen Nivel 2 generada (${stats.recoveredSectors + stats.trimZeroSectors}/${record.totalSectors} sectores ok, ${stats.pendingSectors} pendientes, ${stats.badSectors} malos). SHA-256 imagen=${imageSha256.slice(0, 12)}...`,
  });

  options?.onProgress?.({
    operationId: `img-fast-${sessionId}`,
    sessionId,
    level: 2,
    stage: 'FAST_IMAGE_DONE',
    percent: 100,
    bytesProcessed: device.capacityBytes,
    currentLba: record.totalSectors,
    message: 'Imagen rápida Nivel 2 y mapa sectorial completados.',
    timestamp: now,
  });

  return {imageRecord: record, auditLogs};
}

export function deepRetryImageOperation(
  sessionId: string,
  device: DiskDevice,
  profile: DeviceHardwareProfile | undefined,
  options?: {
    maxRetries?: number;
    splitPass?: boolean;
    reversePass?: boolean;
    customOutputDir?: string;
    isCancelled?: () => boolean;
    onProgress?: (ev: EngineProgressEvent) => void;
  },
): {
  imageRecord: DiskImageRecord;
  auditLogs: AuditLogEntry[];
} {
  const startMs = Date.now();
  const maxRetries = Math.max(1, Math.min(5, options?.maxRetries ?? 3));
  const useSplit = options?.splitPass !== false;
  const useReverse = options?.reversePass !== false;

  const targetDir = options?.customOutputDir
    ? path.resolve(options.customOutputDir)
    : ensurePathInsideBase(IMAGES_DIR, path.join(IMAGES_DIR, sessionId));

  assertDestinationDistinctFromSource(targetDir, device.sourcePath);
  const mapPath = ensurePathInsideBase(targetDir, path.join(targetDir, 'imagen_sector_guard.map.json'));

  const auditLogs: AuditLogEntry[] = [];
  let baseRecord: DiskImageRecord;

  if (!fs.existsSync(mapPath)) {
    const fast = acquireFastImageOperation(sessionId, device, profile, {
      customOutputDir: targetDir,
      isCancelled: options?.isCancelled,
      onProgress: options?.onProgress,
    });
    baseRecord = fast.imageRecord;
    auditLogs.push(...fast.auditLogs);
  } else {
    baseRecord = JSON.parse(fs.readFileSync(mapPath, 'utf8')) as DiskImageRecord;
  }

  const badZones = profile?.simulatedBadSectors ?? [];
  const blockDevice = ReadOnlyBlockDevice.open(device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });
  const cloneFd = fs.openSync(baseRecord.imagePath, 'r+');

  const refinedRuns: SectorMapRun[] = [];
  let recoveredInDeep = 0;

  try {
    const targetRuns = baseRecord.runs;
    for (let i = 0; i < targetRuns.length; i++) {
      if (options?.isCancelled?.()) {
        throw new ReadOnlyEngineError('CANCELLED', 'Pasada profunda Nivel 3 cancelada por el usuario.');
      }

      const run = targetRuns[i];
      if (run.status === 'RECOVERED' || run.status === 'TRIM_ZERO') {
        refinedRuns.push(run);
        continue;
      }

      options?.onProgress?.({
        operationId: `img-deep-${sessionId}`,
        sessionId,
        level: 3,
        stage: useReverse ? 'REVERSE_SPLIT_RETRY' : 'SPLIT_RETRY',
        percent: Math.round(30 + (i / Math.max(1, targetRuns.length)) * 60),
        bytesProcessed: run.startLba * device.sectorSize,
        currentLba: run.startLba,
        message: `Nivel 3 · Refinando zona LBA ${run.startLba}..${run.startLba + run.sectorCount - 1} (${useSplit ? 'Split' : 'Secuencial'}${useReverse ? ' + Lectura inversa' : ''})...`,
        timestamp: new Date().toISOString(),
      });

      const sectorIndexes: number[] = [];
      for (let s = 0; s < run.sectorCount; s++) {
        sectorIndexes.push(run.startLba + s);
      }
      // Reverse sweep iterates tail-to-head over unstable blocks
      const orderedSectors = useReverse ? [...sectorIndexes].reverse() : sectorIndexes;
      const perSectorResults = new Map<number, SectorMapRun>();

      for (const secLba of orderedSectors) {
        if (options?.isCancelled?.()) {
          throw new ReadOnlyEngineError('CANCELLED', 'Pasada profunda Nivel 3 cancelada por el usuario.');
        }

        const badHit = findOverlappingBadZone(secLba, 1, badZones);
        if (badHit && !badHit.recoverableOnRetry) {
          // True permanent physical ECC failure after maxRetries
          perSectorResults.set(secLba, {
            startLba: secLba,
            sectorCount: 1,
            status: 'BAD_SECTOR',
            attempts: run.attempts + maxRetries,
            lastError: `${badHit.reason} (tras ${maxRetries} reintentos en Nivel 3)`,
          });
          blockDevice.recordAudit(
            3,
            'DEEP_IMAGE_SECTOR_FAIL',
            secLba,
            device.sectorSize,
            'WARN',
            `Sector LBA ${secLba} irrecuperable tras ${maxRetries} reintentos: ${badHit.reason}`,
          );
          continue;
        }

        // Healthy boundary sector inside skipped block OR transient slow sector recovered on retry/reverse!
        const secData = blockDevice.readSectors(secLba, 1, 'DEEP_IMAGE_SCRAPE', 3);
        if (secData.length === device.sectorSize) {
          fs.writeSync(cloneFd, secData, 0, secData.length, secLba * device.sectorSize);
          recoveredInDeep++;
          perSectorResults.set(secLba, {
            startLba: secLba,
            sectorCount: 1,
            status: 'RECOVERED',
            attempts: run.attempts + (badHit ? 2 : 1),
          });
        } else {
          perSectorResults.set(secLba, {
            startLba: secLba,
            sectorCount: 1,
            status: 'BAD_SECTOR',
            attempts: run.attempts + maxRetries,
            lastError: 'Lectura incompleta en destino origen',
          });
        }
      }

      // Restore LBA ascending order for contiguous run coalescing
      for (const secLba of sectorIndexes) {
        const res = perSectorResults.get(secLba);
        if (res) refinedRuns.push(res);
      }
    }
  } finally {
    fs.closeSync(cloneFd);
    blockDevice.close();
  }

  const runs = coalesceRuns(refinedRuns);
  const stats = countSectorStats(runs);
  const imageSha256 = computeFileSha256(baseRecord.imagePath);
  const now = new Date().toISOString();
  const passes = [...baseRecord.passesCompleted];
  if (useSplit && !passes.includes('SPLIT_PASS')) passes.push('SPLIT_PASS');
  if (useReverse && !passes.includes('REVERSE_PASS')) passes.push('REVERSE_PASS');
  if (!passes.includes('SCRAPE_RETRIES')) passes.push('SCRAPE_RETRIES');

  const updatedRecord: DiskImageRecord = {
    ...baseRecord,
    mode: 'LEVEL_3_DEEP',
    ...stats,
    passesCompleted: passes,
    imageSha256,
    sha256Match: baseRecord.sourceSha256 === imageSha256,
    durationMs: baseRecord.durationMs + (Date.now() - startMs),
    updatedAt: now,
    runs,
  };

  fs.writeFileSync(mapPath, JSON.stringify(updatedRecord, null, 2), 'utf8');

  auditLogs.push({
    sessionId,
    timestamp: now,
    level: 3,
    operation: 'DEEP_RETRY_IMAGE_COMPLETE',
    targetDevice: device.displayName,
    offsetLba: 0,
    lengthBytes: device.capacityBytes,
    status: stats.badSectors > 0 ? 'WARN' : 'OK',
    detail: `Nivel 3 completado: ${recoveredInDeep} sectores adicionales rescatados (${stats.pendingSectors} pendientes, ${stats.badSectors} sectores físicos dañados aislados). SHA-256 imagen=${imageSha256.slice(0, 12)}...`,
  });

  options?.onProgress?.({
    operationId: `img-deep-${sessionId}`,
    sessionId,
    level: 3,
    stage: 'DEEP_IMAGE_DONE',
    percent: 100,
    bytesProcessed: device.capacityBytes,
    currentLba: updatedRecord.totalSectors,
    message: `Nivel 3 completado: ${recoveredInDeep} sectores rescatados mediante split/lectura inversa.`,
    timestamp: now,
  });

  return {
    imageRecord: updatedRecord,
    auditLogs: [...auditLogs],
  };
}

const MAX_CARVE_SIZE_BYTES = 4 * 1024 * 1024;
const PNG_HEADER = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
const PNG_FOOTER = Buffer.from([0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82]);
const JPEG_HEADER = Buffer.from([0xff, 0xd8, 0xff]);
const JPEG_FOOTER = Buffer.from([0xff, 0xd9]);
const GIF87_HEADER = Buffer.from('GIF87a', 'ascii');
const GIF89_HEADER = Buffer.from('GIF89a', 'ascii');
const GIF_FOOTER = Buffer.from([0x00, 0x3b]);
const PDF_HEADER = Buffer.from('%PDF-1.', 'ascii');
const PDF_FOOTER = Buffer.from('%%EOF', 'ascii');
const ZIP_HEADER = Buffer.from([0x50, 0x4b, 0x03, 0x04]);
const ZIP_EOCD = Buffer.from([0x50, 0x4b, 0x05, 0x06]);
const SQLITE_HEADER = Buffer.from('SQLite format 3\x00', 'ascii');
const ELF_HEADER = Buffer.from([0x7f, 0x45, 0x4c, 0x46]);

export function carveUnallocatedSpaceOperation(
  sessionId: string,
  device: DiskDevice,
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
  const allowedSigs = new Set<CarvedSignatureType>(
    options?.signatures && options.signatures.length > 0
      ? options.signatures
      : ['PNG', 'JPEG', 'GIF', 'PDF', 'ZIP', 'DOCX', 'XLSX', 'PPTX', 'SQLITE', 'WAV', 'AVI', 'MP4', 'HEIC', 'AVIF', 'MP3', 'EXE', 'ELF'],
  );

  const clonePath = ensurePathInsideBase(IMAGES_DIR, path.join(IMAGES_DIR, sessionId, 'imagen_sector_guard.img'));
  const useClone = options?.preferCloneImage !== false && fs.existsSync(clonePath);
  const scanPath = useClone ? clonePath : device.sourcePath;
  const sourceKind: 'CLONE_IMAGE' | 'SOURCE_READ_ONLY' = useClone ? 'CLONE_IMAGE' : 'SOURCE_READ_ONLY';

  const outputDir = options?.customOutputDir
    ? path.resolve(options.customOutputDir)
    : ensurePathInsideBase(CARVED_DIR, path.join(CARVED_DIR, sessionId));
  assertDestinationDistinctFromSource(outputDir, device.sourcePath);
  fs.mkdirSync(outputDir, {recursive: true});
  for (const existing of fs.readdirSync(outputDir)) {
    if (existing.startsWith('carved_')) {
      try {
        fs.unlinkSync(path.join(outputDir, existing));
      } catch {
        // Ignore cleanup failure
      }
    }
  }

  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(scanPath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: useClone ? `${device.displayName} [Clon Nivel 2/3]` : device.displayName,
    auditSink: auditLogs,
  });

  const carvedFiles: CarvedFileEntry[] = [];

  try {
    if (options?.isCancelled?.()) {
      throw new ReadOnlyEngineError('CANCELLED', 'Escaneo de carving Nivel 4 cancelado por el usuario.');
    }

    const totalBytes = Math.min(blockDevice.sizeBytes, 16 * 1024 * 1024);
    options?.onProgress?.({
      operationId: `carve-${sessionId}`,
      sessionId,
      level: 4,
      stage: 'CARVE_SIGNATURE_SCAN',
      percent: 25,
      bytesProcessed: 0,
      currentLba: 0,
      message: `Nivel 4 · Escaneando 17 firmas binarias (${sourceKind === 'CLONE_IMAGE' ? 'sobre clon aislado' : 'solo lectura directa O_RDONLY'})...`,
      timestamp: new Date().toISOString(),
    });

    const fullBuf = blockDevice.readAt(0, totalBytes, 'CARVE_RAW_SCAN', 4);
    const seenOffsets = new Set<number>();
    let idxCounter = 1;

    const recordCarvedArtifact = (
      sig: CarvedSignatureType,
      ext: string,
      offset: number,
      payload: Buffer,
      hasValidFooter: boolean,
    ) => {
      if (seenOffsets.has(offset) || payload.length < 16) return;
      seenOffsets.add(offset);

      const startLba = Math.floor(offset / device.sectorSize);
      const fileName = `carved_${String(idxCounter++).padStart(3, '0')}_LBA${startLba}.${ext}`;
      const recoveredPath = ensurePathInsideBase(outputDir, path.join(outputDir, fileName));
      fs.writeFileSync(recoveredPath, payload);

      const sha256 = crypto.createHash('sha256').update(payload).digest('hex');
      const headerPreviewHex = Array.from(payload.subarray(0, Math.min(16, payload.length)))
        .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
        .join(' ');

      carvedFiles.push({
        sessionId,
        signatureId: sig,
        extension: ext,
        fileName,
        startLba,
        byteOffset: offset,
        sizeBytes: payload.length,
        hasValidFooter,
        sourceKind,
        confidence: hasValidFooter ? 'ALTA' : 'MEDIA',
        sha256,
        headerPreviewHex,
        recoveredPath,
        downloadUrl: `/api/carved/${encodeURIComponent(sessionId)}/${encodeURIComponent(fileName)}`,
      });
    };

    // Scan by 512-byte sector boundaries and known signature headers
    for (let off = 0; off + 16 < fullBuf.length; off += device.sectorSize) {
      if (options?.isCancelled?.()) {
        throw new ReadOnlyEngineError('CANCELLED', 'Carving Nivel 4 cancelado por el usuario.');
      }

      // PNG
      if (allowedSigs.has('PNG') && fullBuf.subarray(off, off + 8).equals(PNG_HEADER)) {
        const endIdx = fullBuf.indexOf(PNG_FOOTER, off + 8);
        if (endIdx > off && endIdx - off <= MAX_CARVE_SIZE_BYTES) {
          recordCarvedArtifact('PNG', 'png', off, fullBuf.subarray(off, endIdx + PNG_FOOTER.length), true);
          continue;
        }
      }

      // JPEG
      if (
        allowedSigs.has('JPEG') &&
        fullBuf.subarray(off, off + 3).equals(JPEG_HEADER) &&
        [0xe0, 0xe1, 0xe2, 0xdb, 0xc0].includes(fullBuf[off + 3])
      ) {
        const endIdx = fullBuf.indexOf(JPEG_FOOTER, off + 4);
        if (endIdx > off && endIdx - off <= MAX_CARVE_SIZE_BYTES) {
          recordCarvedArtifact('JPEG', 'jpg', off, fullBuf.subarray(off, endIdx + JPEG_FOOTER.length), true);
          continue;
        }
      }

      // GIF87a / GIF89a
      if (
        allowedSigs.has('GIF') &&
        (fullBuf.subarray(off, off + 6).equals(GIF87_HEADER) || fullBuf.subarray(off, off + 6).equals(GIF89_HEADER))
      ) {
        const endIdx = fullBuf.indexOf(GIF_FOOTER, off + 10);
        if (endIdx > off && endIdx - off <= MAX_CARVE_SIZE_BYTES) {
          recordCarvedArtifact('GIF', 'gif', off, fullBuf.subarray(off, endIdx + GIF_FOOTER.length), true);
          continue;
        }
      }

      // PDF
      if (allowedSigs.has('PDF') && fullBuf.subarray(off, off + 7).equals(PDF_HEADER)) {
        const eofIdx = fullBuf.indexOf(PDF_FOOTER, off + 8);
        if (eofIdx > off && eofIdx - off <= MAX_CARVE_SIZE_BYTES) {
          let endPos = eofIdx + PDF_FOOTER.length;
          if (fullBuf[endPos] === 0x0d) endPos++;
          if (fullBuf[endPos] === 0x0a) endPos++;
          recordCarvedArtifact('PDF', 'pdf', off, fullBuf.subarray(off, endPos), true);
          continue;
        }
      }

      // ZIP & Office OpenXML (DOCX / XLSX / PPTX)
      if (
        (allowedSigs.has('ZIP') || allowedSigs.has('DOCX') || allowedSigs.has('XLSX') || allowedSigs.has('PPTX')) &&
        fullBuf.subarray(off, off + 4).equals(ZIP_HEADER)
      ) {
        const eocdIdx = fullBuf.indexOf(ZIP_EOCD, off + 30);
        if (eocdIdx > off && eocdIdx + 22 <= fullBuf.length && eocdIdx - off <= MAX_CARVE_SIZE_BYTES) {
          const commentLen = fullBuf.readUInt16LE(eocdIdx + 20);
          const totalZipLen = Math.min(fullBuf.length - off, eocdIdx - off + 22 + commentLen);
          const zipPayload = fullBuf.subarray(off, off + totalZipLen);
          const markerSlice = zipPayload.subarray(0, Math.min(zipPayload.length, 4096));
          let detectedSig: CarvedSignatureType = 'ZIP';
          let detectedExt = 'zip';
          if (markerSlice.includes(Buffer.from('word/', 'ascii')) && allowedSigs.has('DOCX')) {
            detectedSig = 'DOCX';
            detectedExt = 'docx';
          } else if (markerSlice.includes(Buffer.from('xl/', 'ascii')) && allowedSigs.has('XLSX')) {
            detectedSig = 'XLSX';
            detectedExt = 'xlsx';
          } else if (markerSlice.includes(Buffer.from('ppt/', 'ascii')) && allowedSigs.has('PPTX')) {
            detectedSig = 'PPTX';
            detectedExt = 'pptx';
          }
          if (allowedSigs.has(detectedSig)) {
            recordCarvedArtifact(detectedSig, detectedExt, off, zipPayload, true);
            continue;
          }
        }
      }

      // SQLite database header
      if (allowedSigs.has('SQLITE') && fullBuf.subarray(off, off + 16).equals(SQLITE_HEADER)) {
        const pageSizeRaw = fullBuf.readUInt16BE(off + 16);
        const pageSize = pageSizeRaw === 1 ? 65536 : pageSizeRaw;
        const pageCount = fullBuf.readUInt32BE(off + 28);
        const dbSize = pageSize * Math.max(1, pageCount);
        if (pageSize >= 512 && dbSize <= MAX_CARVE_SIZE_BYTES && off + dbSize <= fullBuf.length) {
          recordCarvedArtifact('SQLITE', 'sqlite', off, fullBuf.subarray(off, off + dbSize), true);
          continue;
        }
      }

      // RIFF Containers (WAV / AVI)
      if (
        (allowedSigs.has('WAV') || allowedSigs.has('AVI')) &&
        off + 12 <= fullBuf.length &&
        fullBuf.subarray(off, off + 4).toString('ascii') === 'RIFF'
      ) {
        const riffChunkSize = fullBuf.readUInt32LE(off + 4);
        const riffType = fullBuf.subarray(off + 8, off + 12).toString('ascii');
        const totalRiffLen = riffChunkSize + 8;
        if (totalRiffLen >= 16 && totalRiffLen <= MAX_CARVE_SIZE_BYTES && off + totalRiffLen <= fullBuf.length) {
          if (riffType === 'WAVE' && allowedSigs.has('WAV')) {
            recordCarvedArtifact('WAV', 'wav', off, fullBuf.subarray(off, off + totalRiffLen), true);
            continue;
          }
          if (riffType === 'AVI ' && allowedSigs.has('AVI')) {
            recordCarvedArtifact('AVI', 'avi', off, fullBuf.subarray(off, off + totalRiffLen), true);
            continue;
          }
        }
      }

      // ISO BMFF: MP4, HEIC/HEIF y AVIF comparten contenedor y se distinguen
      // por las brands del ftyp (major + compatibles).
      if (
        (allowedSigs.has('MP4') || allowedSigs.has('HEIC') || allowedSigs.has('AVIF')) &&
        off + 12 <= fullBuf.length &&
        fullBuf.subarray(off + 4, off + 8).toString('ascii') === 'ftyp'
      ) {
        const isHeifBrand = (brand: string): boolean =>
          ['heic', 'heix', 'heim', 'heis', 'hevc', 'hevx', 'hevm', 'hevs', 'mif1', 'msf1'].includes(brand);
        const isAvifBrand = (brand: string): boolean => brand === 'avif' || brand === 'avis';

        const major = fullBuf.subarray(off + 8, off + 12).toString('ascii');
        let hasHeif = isHeifBrand(major);
        let hasAvif = isAvifBrand(major);
        const ftypSize = fullBuf.readUInt32BE(off);
        const ftypEnd =
          ftypSize >= 16 ? Math.min(off + ftypSize, fullBuf.length, off + 4096) : off;
        for (let cursor = off + 16; cursor + 4 <= ftypEnd; cursor += 4) {
          const brand = fullBuf.subarray(cursor, cursor + 4).toString('ascii');
          hasHeif = hasHeif || isHeifBrand(brand);
          hasAvif = hasAvif || isAvifBrand(brand);
        }

        const kind: CarvedSignatureType = hasAvif ? 'AVIF' : hasHeif ? 'HEIC' : 'MP4';
        const ext = kind === 'AVIF' ? 'avif' : kind === 'HEIC' ? 'heic' : 'mp4';
        if (allowedSigs.has(kind)) {
          let boxCursor = off;
          let validBoxes = 0;
          while (boxCursor + 8 <= fullBuf.length && boxCursor - off < MAX_CARVE_SIZE_BYTES) {
            const rawSize = fullBuf.readUInt32BE(boxCursor);
            const boxType = fullBuf.subarray(boxCursor + 4, boxCursor + 8).toString('ascii');
            if (!/^[\x20-\x7e]{4}$/.test(boxType)) break;
            // size == 0: el box llega hasta el final del medio (acotado a la ventana).
            if (rawSize === 0) {
              const end = Math.min(fullBuf.length, off + MAX_CARVE_SIZE_BYTES);
              if (end <= boxCursor) break;
              validBoxes++;
              boxCursor = end;
              break;
            }
            // size == 1: tamaño de 64 bits tras el tipo.
            if (rawSize === 1) {
              if (boxCursor + 16 > fullBuf.length) break;
              const large = fullBuf.readBigUInt64BE(boxCursor + 8);
              if (large < 16n || large > BigInt(fullBuf.length - boxCursor)) break;
              validBoxes++;
              boxCursor += Number(large);
              continue;
            }
            if (rawSize < 8 || boxCursor + rawSize > fullBuf.length) break;
            validBoxes++;
            boxCursor += rawSize;
          }
          if (validBoxes >= 1 && boxCursor - off >= 16) {
            recordCarvedArtifact(kind, ext, off, fullBuf.subarray(off, boxCursor), validBoxes >= 2);
            continue;
          }
        }
      }

      // MP3 with ID3v2 tag header
      if (
        allowedSigs.has('MP3') &&
        off + 10 <= fullBuf.length &&
        fullBuf.subarray(off, off + 3).toString('ascii') === 'ID3' &&
        fullBuf[off + 3] >= 2 &&
        fullBuf[off + 3] <= 4
      ) {
        // Synchsafe 28-bit ID3 tag size
        const tagSize =
          ((fullBuf[off + 6] & 0x7f) << 21) |
          ((fullBuf[off + 7] & 0x7f) << 14) |
          ((fullBuf[off + 8] & 0x7f) << 7) |
          (fullBuf[off + 9] & 0x7f);
        const minLen = 10 + tagSize;
        if (minLen >= 16 && minLen <= MAX_CARVE_SIZE_BYTES && off + minLen <= fullBuf.length) {
          // Include contiguous MP3 MPEG frames if present immediately after ID3 tag
          let endCursor = off + minLen;
          if (endCursor + 4 <= fullBuf.length && fullBuf[endCursor] === 0xff && (fullBuf[endCursor + 1] & 0xe0) === 0xe0) {
            endCursor = Math.min(fullBuf.length, endCursor + 4096);
          }
          recordCarvedArtifact('MP3', 'mp3', off, fullBuf.subarray(off, endCursor), true);
          continue;
        }
      }

      // Windows PE Executable (MZ + PE\0\0 header)
      if (allowedSigs.has('EXE') && off + 64 <= fullBuf.length && fullBuf[off] === 0x4d && fullBuf[off + 1] === 0x5a) {
        const peOff = fullBuf.readUInt32LE(off + 60);
        if (
          peOff >= 64 &&
          peOff <= 1024 &&
          off + peOff + 24 <= fullBuf.length &&
          fullBuf.subarray(off + peOff, off + peOff + 4).equals(Buffer.from([0x50, 0x45, 0x00, 0x00]))
        ) {
          const numSections = fullBuf.readUInt16LE(off + peOff + 6);
          const optSize = fullBuf.readUInt16LE(off + peOff + 20);
          const secTableStart = off + peOff + 24 + optSize;
          let maxEnd = peOff + 24 + optSize;
          for (let s = 0; s < Math.min(numSections, 16); s++) {
            const secOff = secTableStart + s * 40;
            if (secOff + 24 > fullBuf.length) break;
            const rawSize = fullBuf.readUInt32LE(secOff + 16);
            const rawPtr = fullBuf.readUInt32LE(secOff + 20);
            if (rawPtr + rawSize > maxEnd) maxEnd = rawPtr + rawSize;
          }
          const bounded = Math.min(maxEnd, fullBuf.length - off, MAX_CARVE_SIZE_BYTES);
          if (bounded >= 128) {
            recordCarvedArtifact('EXE', 'exe', off, fullBuf.subarray(off, off + bounded), maxEnd <= fullBuf.length - off);
            continue;
          }
        }
      }

      // Linux ELF binary
      if (allowedSigs.has('ELF') && off + 64 <= fullBuf.length && fullBuf.subarray(off, off + 4).equals(ELF_HEADER)) {
        const is64 = fullBuf[off + 4] === 2;
        if (is64 && off + 64 <= fullBuf.length) {
          const shoff = Number(fullBuf.readBigUInt64LE(off + 40));
          const shentsize = fullBuf.readUInt16LE(off + 58);
          const shnum = fullBuf.readUInt16LE(off + 60);
          const elfLen = shoff > 0 && shnum > 0 ? shoff + shentsize * shnum : 4096;
          if (elfLen >= 64 && elfLen <= MAX_CARVE_SIZE_BYTES && off + elfLen <= fullBuf.length) {
            recordCarvedArtifact('ELF', 'elf', off, fullBuf.subarray(off, off + elfLen), shoff > 0);
            continue;
          }
        }
      }
    }

    blockDevice.recordAudit(
      4,
      'CARVE_UNALLOCATED_DONE',
      0,
      totalBytes,
      'OK',
      `Nivel 4 completado (${sourceKind}): ${carvedFiles.length} artefacto(s) reconstruido(s) por firma binaria.`,
    );

    options?.onProgress?.({
      operationId: `carve-${sessionId}`,
      sessionId,
      level: 4,
      stage: 'CARVE_DONE',
      percent: 100,
      bytesProcessed: totalBytes,
      currentLba: Math.floor(totalBytes / device.sectorSize),
      message: `Nivel 4 completado: ${carvedFiles.length} archivo(s) reconstruido(s).`,
      timestamp: new Date().toISOString(),
    });

    return {
      carvedFiles,
      sourceKind,
      auditLogs: blockDevice.drainAuditLogs(),
    };
  } finally {
    blockDevice.close();
  }
}

export function extractCarvedBundleToZip(
  sessionId: string,
  carvedFiles: CarvedFileEntry[],
): {
  safeFileName: string;
  destinationPath: string;
  bytesWritten: number;
  sha256: string;
} {
  const outputDir = ensurePathInsideBase(CARVED_DIR, path.join(CARVED_DIR, sessionId));
  fs.mkdirSync(outputDir, {recursive: true});

  const zipName = `carving_nivel4_${sessionId}.zip`;
  const destinationPath = ensurePathInsideBase(outputDir, path.join(outputDir, zipName));
  const zipInputs: ZipInputEntry[] = [];
  const manifest: string[] = [
    'Zainder Recovery Pro — Manifiesto de Carving Nivel 4',
    `Sesión: ${sessionId}`,
    `Fecha UTC: ${new Date().toISOString()}`,
    '---',
  ];

  for (const c of carvedFiles) {
    if (!fs.existsSync(c.recoveredPath)) continue;
    const data = fs.readFileSync(c.recoveredPath);
    zipInputs.push({name: c.fileName, data});
    manifest.push(
      `${c.fileName} | ${c.signatureId} | LBA=${c.startLba} | ${data.length}B | SHA-256=${c.sha256}`,
    );
  }

  zipInputs.push({
    name: '_MANIFIESTO_CARVING_SHA256.txt',
    data: Buffer.from(manifest.join('\n') + '\n', 'utf8'),
  });

  const zipBuf = buildZipArchive(zipInputs);
  fs.writeFileSync(destinationPath, zipBuf);
  const sha256 = crypto.createHash('sha256').update(zipBuf).digest('hex');

  return {
    safeFileName: zipName,
    destinationPath,
    bytesWritten: zipBuf.length,
    sha256,
  };
}
