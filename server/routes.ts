import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, {type Request, type Response} from 'express';
import multer from 'multer';
import {
  CONTRACT_VERSION,
  type AuditLogEntry,
  type CarvedFileEntry,
  type CarvedSignatureType,
  type DeepScanResult,
  type DiskDevice,
  type DiskEntropySegment,
  type DiskImageRecord,
  type EngineProgressEvent,
  type LabReferralRecord,
  type PartitionInfo,
  type RawSearchMatch,
  type RecoveredFileEntry,
  type SectorHexDump,
  type SystemVolumeInfo,
  type TriageReport,
} from '../shared/contract.ts';
import {
  appendAuditLogs,
  createSessionRecord,
  deleteSessionRecord,
  getDb,
  getFileEntryById,
  getSessionDetail,
  insertRecoveryExport,
  listSessions,
  replaceCarvedFiles,
  replaceSessionAnalysis,
  saveDiskImageRecord,
  saveLabReferral,
  saveTriageReport,
  updateSessionStatus,
} from './db.ts';
import {engineClient} from './engine/engineClient.ts';
import {extractCarvedBundleToZip} from './engine/imagingAndCarving.ts';
import {ensurePathInsideBase} from './engine/readOnlyDevice.ts';

const UPLOADS_DIR = path.resolve(process.cwd(), 'data', 'uploads');
const RECOVERED_DIR = path.resolve(process.cwd(), 'data', 'recovered');
const IMAGES_DIR = path.resolve(process.cwd(), 'data', 'images');
const CARVED_DIR = path.resolve(process.cwd(), 'data', 'carved');
const PREFERENCES_FILE = path.resolve(process.cwd(), 'data', 'preferences.json');
const MAX_PREFERENCES_BYTES = 16 * 1024;
fs.mkdirSync(UPLOADS_DIR, {recursive: true});
fs.mkdirSync(RECOVERED_DIR, {recursive: true});
fs.mkdirSync(IMAGES_DIR, {recursive: true});
fs.mkdirSync(CARVED_DIR, {recursive: true});

interface AccessibilityPreferences {
  theme?: 'light' | 'dark';
  fontScale?: 'normal' | 'large' | 'xlarge';
  dyslexia?: boolean;
  highContrast?: boolean;
}

interface StoredPreferences {
  locale?: 'es' | 'en';
  accessibility?: AccessibilityPreferences;
}

/** Valida las preferencias de interfaz; devuelve null si algún valor no vale. */
function normalizePreferences(input: unknown): StoredPreferences | null {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) return null;
  const raw = input as Record<string, unknown>;
  const result: StoredPreferences = {};
  if (raw.locale !== undefined) {
    if (raw.locale !== 'es' && raw.locale !== 'en') return null;
    result.locale = raw.locale;
  }
  if (raw.accessibility !== undefined) {
    const a11y = raw.accessibility;
    if (typeof a11y !== 'object' || a11y === null || Array.isArray(a11y)) return null;
    const values = a11y as Record<string, unknown>;
    const normalized: AccessibilityPreferences = {};
    if (values.theme !== undefined) {
      if (values.theme !== 'light' && values.theme !== 'dark') return null;
      normalized.theme = values.theme;
    }
    if (values.fontScale !== undefined) {
      if (values.fontScale !== 'normal' && values.fontScale !== 'large' && values.fontScale !== 'xlarge') {
        return null;
      }
      normalized.fontScale = values.fontScale;
    }
    if (values.dyslexia !== undefined) {
      if (typeof values.dyslexia !== 'boolean') return null;
      normalized.dyslexia = values.dyslexia;
    }
    if (values.highContrast !== undefined) {
      if (typeof values.highContrast !== 'boolean') return null;
      normalized.highContrast = values.highContrast;
    }
    result.accessibility = normalized;
  }
  return result;
}

function readPreferences(): StoredPreferences {
  try {
    const stat = fs.statSync(PREFERENCES_FILE);
    if (stat.size > MAX_PREFERENCES_BYTES) return {};
    return normalizePreferences(JSON.parse(fs.readFileSync(PREFERENCES_FILE, 'utf8'))) ?? {};
  } catch {
    return {};
  }
}

function writePreferences(prefs: StoredPreferences): void {
  const tmp = `${PREFERENCES_FILE}.tmp`;
  fs.mkdirSync(path.dirname(PREFERENCES_FILE), {recursive: true});
  fs.writeFileSync(tmp, JSON.stringify(prefs, null, 2), 'utf8');
  fs.renameSync(tmp, PREFERENCES_FILE);
}

const storage = multer.diskStorage({
  destination: (_req, _file, cb) => cb(null, UPLOADS_DIR),
  filename: (_req, file, cb) => {
    const clean = path.basename(file.originalname).replace(/[^a-zA-Z0-9._-]/g, '_');
    const safeName = clean || `disk_image_${Date.now()}.img`;
    cb(null, safeName);
  },
});

const upload = multer({
  storage,
  limits: {fileSize: 64 * 1024 * 1024},
  fileFilter: (_req, file, cb) => {
    if (/\.(img|dd|raw|vhd)$/i.test(file.originalname)) {
      cb(null, true);
    } else {
      cb(new Error('Formato no soportado. Sube una imagen binaria .img, .dd, .raw o .vhd fija.'));
    }
  },
});

export function createApiRouter(): express.Router {
  const router = express.Router();
  const db = getDb();

  router.get('/health', (_req: Request, res: Response) => {
    res.json({ok: true, contractVersion: CONTRACT_VERSION});
  });

  router.get('/preferences', (_req: Request, res: Response) => {
    res.json(readPreferences());
  });

  router.put('/preferences', (req: Request, res: Response) => {
    const body = JSON.stringify(req.body ?? {});
    if (Buffer.byteLength(body, 'utf8') > MAX_PREFERENCES_BYTES) {
      res.status(413).json({error: 'El archivo de preferencias supera el límite permitido.'});
      return;
    }
    const prefs = normalizePreferences(req.body ?? {});
    if (!prefs) {
      res.status(400).json({error: 'Preferencias con valores no admitidos.'});
      return;
    }
    try {
      writePreferences(prefs);
      res.json(prefs);
    } catch (err) {
      res.status(500).json({
        error: `No se pudieron guardar las preferencias: ${err instanceof Error ? err.message : String(err)}`,
      });
    }
  });

  router.get('/contract', (_req: Request, res: Response) => {
    const decisionsPath = path.resolve(process.cwd(), 'DECISIONS.md');
    const decisionsMarkdown = fs.existsSync(decisionsPath)
      ? fs.readFileSync(decisionsPath, 'utf8')
      : '';
    res.json({
      contractVersion: CONTRACT_VERSION,
      brand: 'Zainder Recovery Pro',
      transport: 'Node IPC / JSON-RPC v1.0.0 (Mapeable 1:1 a Named Pipes \\\\.\\pipe\\ZainderRecoveryEngine_v1 en Windows)',
      operations: [
        'EnumerateDevices',
        'RunTriage',
        'AnalyzePartitions',
        'AnalyzeFilesystem',
        'ReadSectorHex',
        'PreviewFile',
        'ExtractFileToDestination',
        'ExtractBundleToZip',
        'VerifySourceIntegrity',
        'CancelOperation',
        'AcquireSectorImage',
        'DeepRetryImagePass',
        'CarveUnallocatedSpace',
        'ScanLostPartitionsAndDeepMft',
        'SearchRawDisk',
        'ComputeDiskEntropy',
      ],
      errorCodes: [
        'READ_ONLY_VIOLATION',
        'DEVICE_NOT_FOUND',
        'DEVICE_UNSTABLE',
        'BITLOCKER_LOCKED',
        'CORRUPT_STRUCTURE',
        'BOUNDS_EXCEEDED',
        'CANCELLED',
        'DESTINATION_SAME_AS_SOURCE',
        'IO_TIMEOUT',
        'PROTOCOL_VERSION_MISMATCH',
        'INTERNAL_ERROR',
      ],
      decisionsMarkdown,
    });
  });

  router.get('/devices', async (req: Request, res: Response) => {
    try {
      const scopeParam = String(req.query.scope ?? 'all');
      const scope =
        scopeParam === 'system' || scopeParam === 'samples' ? scopeParam : 'all';
      const result = await engineClient.invoke<{
        devices: DiskDevice[];
        systemVolumes: SystemVolumeInfo[];
      }>('EnumerateDevices', {scope, includeSystemVolumes: true});
      res.json({devices: result.devices, systemVolumes: result.systemVolumes});
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error listando dispositivos.'});
    }
  });

  router.post('/devices/upload', (req: Request, res: Response) => {
    upload.single('image')(req, res, async (uploadErr) => {
      if (uploadErr) {
        res.status(400).json({
          error: uploadErr instanceof Error ? uploadErr.message : 'Error validando archivo subido.',
        });
        return;
      }
      try {
        if (!req.file) {
          res.status(400).json({error: 'No se recibió ningún archivo de imagen.'});
          return;
        }
        const result = await engineClient.invoke<{
          devices: DiskDevice[];
          systemVolumes: SystemVolumeInfo[];
        }>('EnumerateDevices', {scope: 'system', includeSystemVolumes: true});
        const uploaded = result.devices.find((d) => path.basename(d.sourcePath) === req.file?.filename);
        res.status(201).json({device: uploaded, devices: result.devices, systemVolumes: result.systemVolumes});
      } catch (err) {
        res.status(400).json({error: err instanceof Error ? err.message : 'Error cargando imagen.'});
      }
    });
  });

  router.delete('/devices/uploaded/:deviceId', async (req: Request, res: Response) => {
    try {
      const targetId = String(req.params.deviceId ?? '').trim();
      const result = await engineClient.invoke<{
        devices: DiskDevice[];
        systemVolumes: SystemVolumeInfo[];
      }>('EnumerateDevices', {scope: 'system', includeSystemVolumes: true});
      const target = result.devices.find((d) => d.deviceId === targetId);
      if (!target || target.isSampleLabImage || target.isSystemBlockDevice) {
        res.status(404).json({error: 'Imagen subida no encontrada o protegida.'});
        return;
      }
      const safePath = ensurePathInsideBase(UPLOADS_DIR, target.sourcePath);
      if (fs.existsSync(safePath)) {
        fs.unlinkSync(safePath);
      }
      const remaining = await engineClient.invoke<{
        devices: DiskDevice[];
        systemVolumes: SystemVolumeInfo[];
      }>('EnumerateDevices', {scope: 'system', includeSystemVolumes: true});
      res.json({deleted: true, devices: remaining.devices, systemVolumes: remaining.systemVolumes});
    } catch (err) {
      res.status(400).json({error: err instanceof Error ? err.message : 'Error eliminando imagen subida.'});
    }
  });

  router.get('/sessions', (_req: Request, res: Response) => {
    const sessions = listSessions(db);
    res.json({sessions});
  });

  router.get('/sessions/:id', (req: Request, res: Response) => {
    const detail = getSessionDetail(db, String(req.params.id));
    if (!detail) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    res.json(detail);
  });

  router.get('/sessions/:id/report', (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }

    const lines: string[] = [
      '========================================================================',
      'ZAINDER RECOVERY PRO — INFORME DE TRIAJE Y ANÁLISIS DE SOLO LECTURA',
      '========================================================================',
      `Sesión ID:          ${detail.session.id}`,
      `Fecha creación:     ${detail.session.createdAt}`,
      `Dispositivo:        ${detail.session.deviceName}`,
      `Interfaz / Serie:   ${detail.session.interfaceType} / ${detail.device?.serialNumber ?? '—'}`,
      `Capacidad:          ${detail.session.capacityBytes} bytes`,
      `SHA-256 origen:     ${detail.device?.sourceSha256 ?? 'No calculado'}`,
      `Ruta recomendada:   ${detail.session.recommendedRoute}`,
      `Estado sesión:      ${detail.session.status}`,
      '',
      '--- NIVEL 0: TRIAJE DE ESTABILIDAD ---',
      `Riesgo general:     ${detail.triage?.overallRisk ?? '—'}`,
      `Resumen SMART:      ${detail.triage?.stabilitySummary ?? '—'}`,
      `BitLocker (-FVE-):  ${detail.triage?.bitlockerDetected ? 'DETECTADO' : 'No detectado'}`,
      `SSD TRIM probable:  ${detail.triage?.trimLikely ? 'SÍ' : 'No'}`,
      `Síntomas mecánicos: ${detail.triage?.mechanicalSymptoms ? 'SÍ (PARADA OBLIGATORIA)' : 'No'}`,
      `Recomendación:      ${detail.triage?.recommendationHeadline ?? '—'}`,
      '',
      '--- NIVEL 1: PARTICIONES DETECTADAS ---',
      ...detail.partitions.map((p) => {
        const geom = p.volumeGeometry
          ? ` | Cluster=${p.volumeGeometry.bytesPerCluster}B${
              p.volumeGeometry.metadataStartLba !== undefined
                ? ` | ${p.volumeGeometry.metadataLabel ?? 'Meta'}LBA=${p.volumeGeometry.metadataStartLba}`
                : ''
            }`
          : '';
        return `[${p.partitionIndex}] ${p.scheme} | FS=${p.filesystemType} | StartLBA=${p.startLba} | Sectors=${p.sectorCount} | Label=${p.volumeLabel}${geom}`;
      }),
      '',
      `--- NIVEL 1: ARCHIVOS INDEXADOS (${detail.files.length}) ---`,
      ...detail.files.map((f) => {
        const warn = f.warnings.length > 0 ? ` | Aviso=${f.warnings.join('; ')}` : '';
        return `${f.isDeleted ? '[BORRADO]' : '[ACTIVO] '} ${f.fullPath} | ${f.sizeBytes} B | ${f.recordId} | Confianza=${f.recoveryConfidence}${warn}`;
      }),
      '',
      `--- EXPORTACIONES VERIFICADAS (${detail.exports.length}) ---`,
      ...detail.exports.map(
        (ex) => `${ex.fileName} | ${ex.bytesWritten} B | SHA-256=${ex.sha256}`,
      ),
      '',
      '--- NIVEL 2 / 3: IMAGEN SECTORIAL Y MAPA ---',
      detail.diskImage
        ? [
            `Modo alcanzado:     ${detail.diskImage.mode} (${detail.diskImage.passesCompleted.join(', ')})`,
            `Sectores totales:   ${detail.diskImage.totalSectors}`,
            `Recuperados / TRIM: ${detail.diskImage.recoveredSectors} / ${detail.diskImage.trimZeroSectors}`,
            `Pendientes / Malos: ${detail.diskImage.pendingSectors} / ${detail.diskImage.badSectors}`,
            `SHA-256 imagen:     ${detail.diskImage.imageSha256} (Coincide=${detail.diskImage.sha256Match ? 'SÍ' : 'PARCIAL'})`,
          ].join('\n')
        : 'Sin imagen sectorial generada en esta sesión.',
      '',
      `--- NIVEL 4: CARVING DE FIRMAS (${detail.carvedFiles.length}) ---`,
      ...detail.carvedFiles.map(
        (c) => `${c.fileName} | ${c.signatureId} | LBA=${c.startLba} | ${c.sizeBytes}B | Pie=${c.hasValidFooter ? 'Válido' : 'Parcial'} | SHA-256=${c.sha256}`,
      ),
      '',
      '--- NIVEL 5: DERIVACIÓN A LABORATORIO Y CADENA DE CUSTODIA ---',
      detail.labReferral
        ? `Ticket=${detail.labReferral.ticketCode} | Lab=${detail.labReferral.targetLab} | Fecha=${detail.labReferral.escalatedAt} | Motivo=${detail.labReferral.reason} | Notas=${detail.labReferral.operatorNote}`
        : 'No se registró derivación manual/escaneo Nivel 5.',
      '',
      `--- REGISTRO DE AUDITORÍA DE DISPOSITIVO (${detail.auditLogs.length} eventos) ---`,
      ...detail.auditLogs.map(
        (a) =>
          `${a.timestamp} | N${a.level} | ${a.operation} | LBA=${a.offsetLba} | ${a.lengthBytes}B | ${a.status} | ${a.detail}`,
      ),
      '',
    ];

    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.setHeader(
      'Content-Disposition',
      `attachment; filename="informe_forense_${sessionId.replace(/[^a-zA-Z0-9_-]/g, '_')}.txt"`,
    );
    res.send(lines.join('\n'));
  });

  router.delete('/sessions/:id', (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const deleted = deleteSessionRecord(db, sessionId);
    if (!deleted) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    for (const baseDir of [RECOVERED_DIR, IMAGES_DIR, CARVED_DIR]) {
      try {
        const target = ensurePathInsideBase(baseDir, path.join(baseDir, sessionId));
        if (fs.existsSync(target)) {
          fs.rmSync(target, {recursive: true, force: true});
        }
      } catch {
        // Ignore cleanup errors for non-existent dirs
      }
    }
    res.json({deleted: true});
  });

  router.post('/sessions/:id/verify-integrity', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }

    try {
      const result = await engineClient.invoke<{
        initialSha256: string;
        currentSha256: string;
        intact: boolean;
        verifiedAt: string;
        auditLogs: AuditLogEntry[];
      }>('VerifySourceIntegrity', {
        sessionId,
        deviceId: detail.device.deviceId,
        expectedSha256: detail.device.sourceSha256,
      });
      appendAuditLogs(db, result.auditLogs);
      res.json(result);
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error verificando SHA-256.'});
    }
  });

  router.get('/sessions/:id/events', (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders();

    const listener = (ev: EngineProgressEvent) => {
      res.write(`data: ${JSON.stringify(ev)}\n\n`);
    };

    engineClient.on(`progress:${sessionId}`, listener);
    req.on('close', () => {
      engineClient.off(`progress:${sessionId}`, listener);
    });
  });

  router.post('/sessions', async (req: Request, res: Response) => {
    try {
      const deviceId = String(req.body?.deviceId ?? '').trim();
      if (!deviceId) {
        res.status(400).json({error: 'Debes seleccionar un dispositivo o imagen.'});
        return;
      }

      const sessionId = `ses-${crypto.randomUUID().slice(0, 8)}`;
      const triageResult = await engineClient.invoke<{
        device: DiskDevice;
        report: TriageReport;
        auditLogs: AuditLogEntry[];
      }>('RunTriage', {sessionId, deviceId}, sessionId);

      const {device, report, auditLogs} = triageResult;
      const initialStatus =
        report.recommendedRoute === 'LEVEL_5_LAB_REFERRAL'
          ? 'DERIVADO_LAB'
          : report.recommendedRoute === 'LEVEL_2_FAST_IMAGE' ||
              report.recommendedRoute === 'LEVEL_3_DEEP_IMAGE'
            ? 'DERIVADO_IMAGEN'
            : 'TRIAJE_COMPLETADO';

      createSessionRecord(
        db,
        {
          id: sessionId,
          deviceId: device.deviceId,
          deviceName: device.displayName,
          interfaceType: device.interfaceType,
          capacityBytes: device.capacityBytes,
          createdAt: report.evaluatedAt,
          status: initialStatus,
          recommendedRoute: report.recommendedRoute,
          currentLevel: 0,
          partitionsFound: 0,
          filesFound: 0,
          deletedFilesFound: 0,
        },
        device,
      );
      saveTriageReport(db, report);
      appendAuditLogs(db, auditLogs);

      const detail = getSessionDetail(db, sessionId);
      res.status(201).json(detail);
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error ejecutando triaje Nivel 0.'});
    }
  });

  router.post('/sessions/:id/analyze', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.triage || !detail.device) {
      res.status(404).json({error: 'Sesión o informe de triaje no encontrado.'});
      return;
    }

    const acknowledgeRisk = Boolean(req.body?.acknowledgeRisk);
    if (!detail.triage.allowDirectLogicalAnalysis) {
      appendAuditLogs(db, [
        {
          sessionId,
          timestamp: new Date().toISOString(),
          level: 1,
          operation: 'LOGICAL_SCAN_BLOCKED',
          targetDevice: detail.device.displayName,
          offsetLba: 0,
          lengthBytes: 0,
          status: 'BLOCKED',
          detail: 'Análisis lógico bloqueado por Nivel 0: síntomas mecánicos críticos (derivación Nivel 5).',
        },
      ]);
      res.status(409).json({
        error:
          'Análisis directo bloqueado por seguridad: el Nivel 0 detectó síntomas mecánicos críticos. Recomendación obligatoria: detener lectura y derivar a laboratorio (Nivel 5).',
      });
      return;
    }

    if (detail.triage.requiresExplicitRiskAck && !acknowledgeRisk) {
      res.status(409).json({
        error:
          'Este disco presenta advertencias de deterioro en Nivel 0. Confirma explícitamente el riesgo antes de ejecutar un análisis lógico directo.',
      });
      return;
    }

    try {
      const analysis = await engineClient.invoke<{
        partitions: PartitionInfo[];
        files: RecoveredFileEntry[];
        warnings: string[];
        auditLogs: AuditLogEntry[];
      }>(
        'AnalyzeFilesystem',
        {
          sessionId,
          deviceId: detail.device.deviceId,
          trimLikely: detail.triage.trimLikely,
        },
        sessionId,
      );

      replaceSessionAnalysis(db, sessionId, analysis.partitions, analysis.files);
      updateSessionStatus(db, sessionId, 'ANALISIS_COMPLETADO', Math.max(detail.session.currentLevel, 1));
      appendAuditLogs(db, analysis.auditLogs);

      const updated = getSessionDetail(db, sessionId);
      res.json({...updated, analysisWarnings: analysis.warnings});
    } catch (err) {
      const message = err instanceof Error ? err.message : 'Error en análisis lógico Nivel 1.';
      appendAuditLogs(db, [
        {
          sessionId,
          timestamp: new Date().toISOString(),
          level: 1,
          operation: 'ANALYZE_ERROR',
          targetDevice: detail.device.displayName,
          offsetLba: 0,
          lengthBytes: 0,
          status: 'ERROR',
          detail: message,
        },
      ]);
      res.status(500).json({error: message});
    }
  });

  // Deep Recovery: Lost/Deleted Partition Finder & Raw $MFT Orphan Reconstructor
  router.post('/sessions/:id/deep-scan', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.triage || !detail.device) {
      res.status(404).json({error: 'Sesión o informe de triaje no encontrado.'});
      return;
    }
    if (!detail.triage.allowDirectLogicalAnalysis) {
      res.status(409).json({
        error: 'Escaneo profundo bloqueado: síntomas mecánicos críticos requieren derivación a laboratorio (Nivel 5).',
      });
      return;
    }

    try {
      const scanRes = await engineClient.invoke<{
        deepScan: DeepScanResult;
        mergedPartitions: PartitionInfo[];
        mergedFiles: RecoveredFileEntry[];
        auditLogs: AuditLogEntry[];
      }>(
        'ScanLostPartitionsAndDeepMft',
        {
          sessionId,
          deviceId: detail.device.deviceId,
          existingPartitions: detail.partitions,
          existingFiles: detail.files,
        },
        sessionId,
      );

      replaceSessionAnalysis(db, sessionId, scanRes.mergedPartitions, scanRes.mergedFiles);
      updateSessionStatus(db, sessionId, 'ANALISIS_COMPLETADO', Math.max(detail.session.currentLevel, 1));
      appendAuditLogs(db, scanRes.auditLogs);

      const updated = getSessionDetail(db, sessionId);
      res.json({deepScan: scanRes.deepScan, detail: updated});
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Error ejecutando escaneo profundo de particiones/$MFT.',
      });
    }
  });

  // Raw Disk Binary Search (ASCII / UTF-16LE / HEX)
  router.post('/sessions/:id/search', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.triage || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    if (!detail.triage.allowDirectLogicalAnalysis) {
      res.status(409).json({
        error: 'Búsqueda cruda bloqueada por síntomas mecánicos críticos (Nivel 5 obligatorio).',
      });
      return;
    }

    const query = String(req.body?.query ?? '').trim();
    if (!query) {
      res.status(400).json({error: 'Debes indicar un patrón ASCII, UTF-16LE o HEX para buscar.'});
      return;
    }
    const encodingRaw = String(req.body?.encoding ?? 'ASCII').toUpperCase();
    const encoding = encodingRaw === 'UTF16LE' || encodingRaw === 'HEX' ? encodingRaw : 'ASCII';
    const maxMatches = Math.min(200, Math.max(1, Number(req.body?.maxMatches ?? 50)));

    try {
      const searchRes = await engineClient.invoke<{
        matches: RawSearchMatch[];
        scannedBytes: number;
        auditLogs: AuditLogEntry[];
      }>('SearchRawDisk', {
        sessionId,
        deviceId: detail.device.deviceId,
        query,
        encoding,
        maxMatches,
      });
      appendAuditLogs(db, searchRes.auditLogs);
      res.json({matches: searchRes.matches, scannedBytes: searchRes.scannedBytes});
    } catch (err) {
      res.status(400).json({
        error: err instanceof Error ? err.message : 'Error ejecutando búsqueda binaria en disco.',
      });
    }
  });

  // Shannon Entropy Sector Distribution Map
  router.get('/sessions/:id/entropy', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.triage || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    if (!detail.triage.allowDirectLogicalAnalysis) {
      res.status(409).json({
        error: 'Mapa de entropía bloqueado por síntomas mecánicos críticos (Nivel 5 obligatorio).',
      });
      return;
    }

    const segmentCount = Math.min(128, Math.max(16, Number(req.query.segments ?? 64) || 64));
    try {
      const entRes = await engineClient.invoke<{
        segments: DiskEntropySegment[];
        averageEntropy: number;
        auditLogs: AuditLogEntry[];
      }>('ComputeDiskEntropy', {
        sessionId,
        deviceId: detail.device.deviceId,
        segmentCount,
      });
      appendAuditLogs(db, entRes.auditLogs);
      res.json({segments: entRes.segments, averageEntropy: entRes.averageEntropy});
    } catch (err) {
      res.status(500).json({
        error: err instanceof Error ? err.message : 'Error calculando mapa de entropía Shannon.',
      });
    }
  });

  router.post('/sessions/:id/cancel', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const cancelled = await engineClient.cancelSession(sessionId);
    if (cancelled) {
      updateSessionStatus(db, sessionId, 'CANCELADO', 1);
      appendAuditLogs(db, [
        {
          sessionId,
          timestamp: new Date().toISOString(),
          level: 1,
          operation: 'CANCEL_OPERATION',
          targetDevice: sessionId,
          offsetLba: 0,
          lengthBytes: 0,
          status: 'WARN',
          detail: 'Cancelación solicitada por el usuario vía contrato IPC.',
        },
      ]);
    }
    res.json({cancelled});
  });

  router.get('/sessions/:id/sector', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const lba = Number(req.query.lba ?? 0);
    const count = Number(req.query.count ?? 1);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    if (!Number.isInteger(lba) || lba < 0 || lba >= detail.device.totalSectors) {
      res.status(400).json({error: `LBA fuera de límites (0..${detail.device.totalSectors - 1}).`});
      return;
    }

    try {
      const result = await engineClient.invoke<{dump: SectorHexDump; auditLogs: AuditLogEntry[]}>(
        'ReadSectorHex',
        {sessionId, deviceId: detail.device.deviceId, lba, sectorCount: count},
      );
      appendAuditLogs(db, result.auditLogs);
      res.json(result.dump);
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error leyendo sector.'});
    }
  });

  router.post('/sessions/:id/recover', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const fileEntryId = Number(req.body?.fileEntryId);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }

    const entry = getFileEntryById(db, sessionId, fileEntryId);
    if (!entry || entry.isDirectory) {
      res.status(404).json({error: 'Archivo recuperable no encontrado en la sesión.'});
      return;
    }

    try {
      const extracted = await engineClient.invoke<{
        destinationPath: string;
        safeFileName: string;
        bytesWritten: number;
        sha256: string;
        auditLogs: AuditLogEntry[];
      }>('ExtractFileToDestination', {
        sessionId,
        deviceId: detail.device.deviceId,
        entry,
      });

      appendAuditLogs(db, extracted.auditLogs);

      const exportRecord = insertRecoveryExport(db, {
        sessionId,
        fileEntryId,
        fileName: extracted.safeFileName,
        destinationPath: extracted.destinationPath,
        bytesWritten: extracted.bytesWritten,
        sha256: extracted.sha256,
        status: 'COMPLETADO',
        createdAt: new Date().toISOString(),
        downloadUrl: `/api/recovered/${encodeURIComponent(sessionId)}/${encodeURIComponent(extracted.safeFileName)}`,
      });

      res.status(201).json({exportRecord});
    } catch (err) {
      res.status(400).json({error: err instanceof Error ? err.message : 'Error exportando archivo.'});
    }
  });

  router.get('/sessions/:id/files/:fileId/preview', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const fileEntryId = Number(req.params.fileId);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    const entry = getFileEntryById(db, sessionId, fileEntryId);
    if (!entry || entry.isDirectory) {
      res.status(404).json({error: 'Archivo no encontrado.'});
      return;
    }

    try {
      const preview = await engineClient.invoke<{
        bytesRead: number;
        isLikelyText: boolean;
        textPreview: string;
        hexLines: Array<{offsetHex: string; bytesHex: string; ascii: string}>;
        sha256: string;
        auditLogs: AuditLogEntry[];
      }>('PreviewFile', {
        sessionId,
        deviceId: detail.device.deviceId,
        entry,
        maxBytes: 4096,
      });
      appendAuditLogs(db, preview.auditLogs);
      res.json(preview);
    } catch (err) {
      res.status(400).json({error: err instanceof Error ? err.message : 'Error generando vista previa.'});
    }
  });

  router.post('/sessions/:id/recover-bundle', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const ids = Array.isArray(req.body?.fileEntryIds)
      ? (req.body.fileEntryIds as unknown[]).map((v) => Number(v)).filter((n) => Number.isInteger(n))
      : [];

    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    if (ids.length === 0) {
      res.status(400).json({error: 'Selecciona al menos un archivo para exportar en lote.'});
      return;
    }

    const entries = ids
      .map((id) => getFileEntryById(db, sessionId, id))
      .filter((e): e is RecoveredFileEntry => e !== null && !e.isDirectory);

    if (entries.length === 0) {
      res.status(404).json({error: 'Ninguno de los archivos seleccionados es válido.'});
      return;
    }

    try {
      const bundle = await engineClient.invoke<{
        destinationPath: string;
        safeFileName: string;
        bytesWritten: number;
        sha256: string;
        fileCount: number;
        auditLogs: AuditLogEntry[];
      }>('ExtractBundleToZip', {
        sessionId,
        deviceId: detail.device.deviceId,
        entries,
      });

      appendAuditLogs(db, bundle.auditLogs);
      const exportRecord = insertRecoveryExport(db, {
        sessionId,
        fileEntryId: entries[0].id ?? 0,
        fileName: `${bundle.safeFileName} (${bundle.fileCount} archivos + manifiesto SHA-256)`,
        destinationPath: bundle.destinationPath,
        bytesWritten: bundle.bytesWritten,
        sha256: bundle.sha256,
        status: 'COMPLETADO',
        createdAt: new Date().toISOString(),
        downloadUrl: `/api/recovered/${encodeURIComponent(sessionId)}/${encodeURIComponent(bundle.safeFileName)}`,
      });

      res.status(201).json({exportRecord});
    } catch (err) {
      res.status(400).json({error: err instanceof Error ? err.message : 'Error generando paquete ZIP.'});
    }
  });

  router.get('/recovered/:sessionId/:filename', (req: Request, res: Response) => {
    try {
      const sessionDir = ensurePathInsideBase(RECOVERED_DIR, path.join(RECOVERED_DIR, String(req.params.sessionId)));
      const filePath = ensurePathInsideBase(sessionDir, path.join(sessionDir, path.basename(String(req.params.filename))));
      if (!fs.existsSync(filePath)) {
        res.status(404).json({error: 'Archivo recuperado no encontrado.'});
        return;
      }
      res.download(filePath);
    } catch {
      res.status(400).json({error: 'Ruta de descarga inválida.'});
    }
  });

  // Level 2: Fast Sector-by-Sector Image Acquisition + Sector Map
  router.post('/sessions/:id/image-fast', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.triage || !detail.device) {
      res.status(404).json({error: 'Sesión o triaje Nivel 0 no encontrado.'});
      return;
    }
    if (detail.triage.mechanicalSymptoms || !detail.triage.allowDirectLogicalAnalysis) {
      appendAuditLogs(db, [
        {
          sessionId,
          timestamp: new Date().toISOString(),
          level: 2,
          operation: 'FAST_IMAGE_BLOCKED',
          targetDevice: detail.device.displayName,
          offsetLba: 0,
          lengthBytes: 0,
          status: 'BLOCKED',
          detail: 'Imagen Nivel 2 bloqueada: síntomas mecánicos críticos detectados en Nivel 0 (Nivel 5 obligatorio).',
        },
      ]);
      res.status(409).json({
        error:
          'Adquisición de imagen bloqueada por seguridad física: el disco presenta síntomas mecánicos críticos. Deriva a laboratorio (Nivel 5).',
      });
      return;
    }

    const blockSizeSectors = Number(req.body?.blockSizeSectors ?? 64);
    try {
      const result = await engineClient.invoke<{
        imageRecord: DiskImageRecord;
        auditLogs: AuditLogEntry[];
      }>(
        'AcquireSectorImage',
        {sessionId, deviceId: detail.device.deviceId, blockSizeSectors},
        sessionId,
      );
      saveDiskImageRecord(db, result.imageRecord);
      updateSessionStatus(db, sessionId, 'IMAGEN_COMPLETADA', Math.max(detail.session.currentLevel, 2));
      appendAuditLogs(db, result.auditLogs);
      res.json(getSessionDetail(db, sessionId));
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error generando imagen rápida Nivel 2.'});
    }
  });

  // Level 3: Deep Multi-Pass Split / Reverse / Retry Imaging
  router.post('/sessions/:id/image-deep', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.triage || !detail.device) {
      res.status(404).json({error: 'Sesión o triaje Nivel 0 no encontrado.'});
      return;
    }
    if (detail.triage.mechanicalSymptoms || !detail.triage.allowDirectLogicalAnalysis) {
      appendAuditLogs(db, [
        {
          sessionId,
          timestamp: new Date().toISOString(),
          level: 3,
          operation: 'DEEP_IMAGE_BLOCKED',
          targetDevice: detail.device.displayName,
          offsetLba: 0,
          lengthBytes: 0,
          status: 'BLOCKED',
          detail: 'Imagen profunda Nivel 3 bloqueada por síntomas mecánicos críticos (Nivel 5 obligatorio).',
        },
      ]);
      res.status(409).json({
        error:
          'Pasada profunda bloqueada por riesgo de daño físico irreversible en platos. Utiliza Nivel 5 (Laboratorio).',
      });
      return;
    }

    const maxRetries = Number(req.body?.maxRetries ?? 3);
    const splitPass = req.body?.splitPass !== false;
    const reversePass = req.body?.reversePass !== false;
    try {
      const result = await engineClient.invoke<{
        imageRecord: DiskImageRecord;
        auditLogs: AuditLogEntry[];
      }>(
        'DeepRetryImagePass',
        {sessionId, deviceId: detail.device.deviceId, maxRetries, splitPass, reversePass},
        sessionId,
      );
      saveDiskImageRecord(db, result.imageRecord);
      updateSessionStatus(db, sessionId, 'IMAGEN_COMPLETADA', Math.max(detail.session.currentLevel, 3));
      appendAuditLogs(db, result.auditLogs);
      res.json(getSessionDetail(db, sessionId));
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error en imagen profunda Nivel 3.'});
    }
  });

  router.get('/images/:sessionId/:filename', (req: Request, res: Response) => {
    try {
      const sessionDir = ensurePathInsideBase(IMAGES_DIR, path.join(IMAGES_DIR, String(req.params.sessionId)));
      const filePath = ensurePathInsideBase(sessionDir, path.join(sessionDir, path.basename(String(req.params.filename))));
      if (!fs.existsSync(filePath)) {
        res.status(404).json({error: 'Archivo de imagen/mapa no encontrado.'});
        return;
      }
      res.download(filePath);
    } catch {
      res.status(400).json({error: 'Ruta de descarga de imagen inválida.'});
    }
  });

  // Level 4: Signature Carving & Unallocated Reconstruction
  router.post('/sessions/:id/carve', async (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.triage || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }

    const hasClone = Boolean(detail.diskImage && fs.existsSync(detail.diskImage.imagePath));
    if (!hasClone && (detail.triage.mechanicalSymptoms || !detail.triage.allowDirectLogicalAnalysis)) {
      res.status(409).json({
        error: 'Carving directo bloqueado sobre unidad con síntomas mecánicos críticos sin imagen clonada previa.',
      });
      return;
    }

    const signatures = Array.isArray(req.body?.signatures)
      ? (req.body.signatures as CarvedSignatureType[])
      : undefined;
    const preferCloneImage = req.body?.preferCloneImage !== false;

    try {
      const result = await engineClient.invoke<{
        carvedFiles: CarvedFileEntry[];
        sourceKind: 'CLONE_IMAGE' | 'SOURCE_READ_ONLY';
        auditLogs: AuditLogEntry[];
      }>(
        'CarveUnallocatedSpace',
        {sessionId, deviceId: detail.device.deviceId, signatures, preferCloneImage},
        sessionId,
      );
      replaceCarvedFiles(db, sessionId, result.carvedFiles);
      updateSessionStatus(db, sessionId, 'CARVING_COMPLETADO', Math.max(detail.session.currentLevel, 4));
      appendAuditLogs(db, result.auditLogs);
      res.json(getSessionDetail(db, sessionId));
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error ejecutando carving Nivel 4.'});
    }
  });

  router.post('/sessions/:id/carve-zip', (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }
    const targetIds = Array.isArray(req.body?.carvedIds)
      ? new Set((req.body.carvedIds as unknown[]).map((v) => Number(v)))
      : null;
    const selected = targetIds
      ? detail.carvedFiles.filter((c) => c.id !== undefined && targetIds.has(c.id))
      : detail.carvedFiles;

    if (selected.length === 0) {
      res.status(400).json({error: 'No hay artefactos de carving para empaquetar en ZIP.'});
      return;
    }
    try {
      const zipRes = extractCarvedBundleToZip(sessionId, selected);
      appendAuditLogs(db, [
        {
          sessionId,
          timestamp: new Date().toISOString(),
          level: 4,
          operation: 'EXPORT_CARVED_ZIP',
          targetDevice: detail.session.deviceName,
          offsetLba: 0,
          lengthBytes: zipRes.bytesWritten,
          status: 'OK',
          detail: `Paquete ZIP Carving Nivel 4 (${selected.length} archivos) generado, SHA-256 ${zipRes.sha256.slice(0, 12)}...`,
        },
      ]);
      res.status(201).json({
        fileName: zipRes.safeFileName,
        bytesWritten: zipRes.bytesWritten,
        sha256: zipRes.sha256,
        downloadUrl: `/api/carved/${encodeURIComponent(sessionId)}/${encodeURIComponent(zipRes.safeFileName)}`,
      });
    } catch (err) {
      res.status(500).json({error: err instanceof Error ? err.message : 'Error generando ZIP de carving.'});
    }
  });

  router.get('/carved/:sessionId/:filename', (req: Request, res: Response) => {
    try {
      const sessionDir = ensurePathInsideBase(CARVED_DIR, path.join(CARVED_DIR, String(req.params.sessionId)));
      const filePath = ensurePathInsideBase(sessionDir, path.join(sessionDir, path.basename(String(req.params.filename))));
      if (!fs.existsSync(filePath)) {
        res.status(404).json({error: 'Artefacto de carving no encontrado.'});
        return;
      }
      if (req.query.inline === '1') {
        res.sendFile(filePath);
        return;
      }
      res.download(filePath);
    } catch {
      res.status(400).json({error: 'Ruta de descarga de carving inválida.'});
    }
  });

  // Level 5: Hardware Stop & Chain-of-Custody Lab Referral
  router.post('/sessions/:id/lab-referral', (req: Request, res: Response) => {
    const sessionId = String(req.params.id);
    const detail = getSessionDetail(db, sessionId);
    if (!detail || !detail.device) {
      res.status(404).json({error: 'Sesión no encontrada.'});
      return;
    }

    const ticketCode = String(req.body?.ticketCode ?? `LAB-${sessionId.slice(-6).toUpperCase()}`).trim();
    const targetLab = String(req.body?.targetLab ?? 'Laboratorio Clean-Room ISO-5').trim();
    const operatorNote = String(req.body?.operatorNote ?? '').trim();
    const reason = String(
      req.body?.reason ??
        (detail.triage?.mechanicalSymptoms
          ? 'Síntomas mecánicos críticos detectados en triaje Nivel 0'
          : 'Derivación preventiva solicitada por el operador'),
    ).trim();

    const referral: LabReferralRecord = {
      sessionId,
      ticketCode: ticketCode || `LAB-${sessionId.slice(-6).toUpperCase()}`,
      targetLab: targetLab || 'Laboratorio Clean-Room ISO-5',
      operatorNote,
      escalatedAt: new Date().toISOString(),
      reason,
    };

    saveLabReferral(db, referral);
    updateSessionStatus(db, sessionId, 'DERIVADO_LAB', 5, 'LEVEL_5_LAB_REFERRAL');
    appendAuditLogs(db, [
      {
        sessionId,
        timestamp: referral.escalatedAt,
        level: 5,
        operation: 'LAB_REFERRAL_CUSTODY',
        targetDevice: detail.device.displayName,
        offsetLba: 0,
        lengthBytes: 0,
        status: 'WARN',
        detail: `Derivación Nivel 5 registrada (Ticket ${referral.ticketCode} -> ${referral.targetLab}). Motivo: ${referral.reason}`,
      },
    ]);

    res.status(201).json(getSessionDetail(db, sessionId));
  });

  return router;
}
