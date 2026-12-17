import {CONTRACT_VERSION, type EngineRequest, type EngineResponse} from '../../shared/contract.ts';
import {
  enumerateDevicesWithScope,
  extractFileOperation,
  extractMultipleFilesToZipOperation,
  previewFileOperation,
  readSectorHexOperation,
  runAcquireFastImageOperation,
  runCarveUnallocatedOperation,
  runComputeDiskEntropyOperation,
  runDeepPartitionAndMftScanOperation,
  runDeepRetryImageOperation,
  runLogicalAnalysisOperation,
  runSearchRawDiskOperation,
  runTriageOperation,
  verifySourceIntegrityOperation,
} from './engineCore.ts';
import {ReadOnlyEngineError} from './readOnlyDevice.ts';

const cancelledRequests = new Set<string>();

function sendResponse(res: EngineResponse): void {
  if (typeof process.send === 'function') {
    process.send({type: 'response', data: res});
  }
}

process.on('message', (msg: unknown) => {
  const req = msg as EngineRequest<Record<string, unknown>>;
  if (!req || typeof req !== 'object' || !req.operation) return;

  const start = Date.now();
  const replyError = (code: string, message: string, recoverable = true) => {
    sendResponse({
      requestId: req.requestId,
      contractVersion: CONTRACT_VERSION,
      ok: false,
      error: {
        code: code as NonNullable<EngineResponse['error']>['code'],
        message,
        recoverable,
      },
      durationMs: Date.now() - start,
      timestamp: new Date().toISOString(),
    });
  };

  if (req.contractVersion !== CONTRACT_VERSION) {
    replyError(
      'PROTOCOL_VERSION_MISMATCH',
      `Versión de contrato incompatible: recibido ${req.contractVersion}, esperado ${CONTRACT_VERSION}.`,
      false,
    );
    return;
  }

  try {
    if (req.operation === 'CancelOperation') {
      const targetReqId = String(req.payload.targetRequestId ?? '');
      if (targetReqId) cancelledRequests.add(targetReqId);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result: {cancelled: targetReqId},
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    const emitProgress = (ev: unknown) => {
      if (typeof process.send === 'function') {
        process.send({type: 'progress', data: ev});
      }
    };

    if (req.operation === 'EnumerateDevices') {
      const scopeRaw = String(req.payload.scope ?? 'all');
      const scope =
        scopeRaw === 'system' || scopeRaw === 'samples' ? scopeRaw : 'all';
      const result = enumerateDevicesWithScope(scope);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result: req.payload.includeSystemVolumes
          ? {devices: result.devices, systemVolumes: result.systemVolumes}
          : result.devices,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'RunTriage') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const result = runTriageOperation(sessionId, deviceId, emitProgress);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'AnalyzeFilesystem' || req.operation === 'AnalyzePartitions') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const trimLikely = Boolean(req.payload.trimLikely);
      const result = runLogicalAnalysisOperation(sessionId, deviceId, trimLikely, {
        isCancelled: () => cancelledRequests.has(req.requestId),
        onProgress: emitProgress,
      });
      cancelledRequests.delete(req.requestId);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'ReadSectorHex') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const lba = Number(req.payload.lba ?? 0);
      const sectorCount = Number(req.payload.sectorCount ?? 1);
      const result = readSectorHexOperation(sessionId, deviceId, lba, sectorCount);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'PreviewFile') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const entry = req.payload.entry as Parameters<typeof previewFileOperation>[2];
      const maxBytes = Number(req.payload.maxBytes ?? 4096);
      const result = previewFileOperation(sessionId, deviceId, entry, maxBytes);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'ExtractFileToDestination') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const entry = req.payload.entry as Parameters<typeof extractFileOperation>[2];
      const customOutputDir = req.payload.customOutputDir
        ? String(req.payload.customOutputDir)
        : undefined;
      const result = extractFileOperation(sessionId, deviceId, entry, customOutputDir);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'ExtractBundleToZip') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const entries = req.payload.entries as Parameters<typeof extractMultipleFilesToZipOperation>[2];
      const customOutputDir = req.payload.customOutputDir
        ? String(req.payload.customOutputDir)
        : undefined;
      const result = extractMultipleFilesToZipOperation(sessionId, deviceId, entries, customOutputDir);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'VerifySourceIntegrity') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const expectedSha256 = req.payload.expectedSha256 ? String(req.payload.expectedSha256) : undefined;
      const result = verifySourceIntegrityOperation(sessionId, deviceId, expectedSha256);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'AcquireSectorImage') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const blockSizeSectors = req.payload.blockSizeSectors ? Number(req.payload.blockSizeSectors) : undefined;
      const customOutputDir = req.payload.customOutputDir ? String(req.payload.customOutputDir) : undefined;
      const result = runAcquireFastImageOperation(sessionId, deviceId, {
        blockSizeSectors,
        customOutputDir,
        isCancelled: () => cancelledRequests.has(req.requestId),
        onProgress: emitProgress,
      });
      cancelledRequests.delete(req.requestId);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'DeepRetryImagePass') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const maxRetries = req.payload.maxRetries ? Number(req.payload.maxRetries) : undefined;
      const splitPass = req.payload.splitPass !== undefined ? Boolean(req.payload.splitPass) : undefined;
      const reversePass = req.payload.reversePass !== undefined ? Boolean(req.payload.reversePass) : undefined;
      const customOutputDir = req.payload.customOutputDir ? String(req.payload.customOutputDir) : undefined;
      const result = runDeepRetryImageOperation(sessionId, deviceId, {
        maxRetries,
        splitPass,
        reversePass,
        customOutputDir,
        isCancelled: () => cancelledRequests.has(req.requestId),
        onProgress: emitProgress,
      });
      cancelledRequests.delete(req.requestId);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'CarveUnallocatedSpace') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const signatures = Array.isArray(req.payload.signatures)
        ? (req.payload.signatures as Parameters<typeof runCarveUnallocatedOperation>[2] extends infer O
            ? O extends {signatures?: infer S}
              ? S
              : never
            : never)
        : undefined;
      const preferCloneImage =
        req.payload.preferCloneImage !== undefined ? Boolean(req.payload.preferCloneImage) : undefined;
      const customOutputDir = req.payload.customOutputDir ? String(req.payload.customOutputDir) : undefined;
      const result = runCarveUnallocatedOperation(sessionId, deviceId, {
        signatures,
        preferCloneImage,
        customOutputDir,
        isCancelled: () => cancelledRequests.has(req.requestId),
        onProgress: emitProgress,
      });
      cancelledRequests.delete(req.requestId);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'ScanLostPartitionsAndDeepMft') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const existingPartitions = (req.payload.existingPartitions ?? []) as Parameters<
        typeof runDeepPartitionAndMftScanOperation
      >[2];
      const existingFiles = (req.payload.existingFiles ?? []) as Parameters<
        typeof runDeepPartitionAndMftScanOperation
      >[3];
      const result = runDeepPartitionAndMftScanOperation(
        sessionId,
        deviceId,
        existingPartitions,
        existingFiles,
      );
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'SearchRawDisk') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const query = String(req.payload.query ?? '');
      const encodingRaw = String(req.payload.encoding ?? 'ASCII').toUpperCase();
      const encoding =
        encodingRaw === 'UTF16LE' || encodingRaw === 'HEX' ? encodingRaw : 'ASCII';
      const maxMatches = req.payload.maxMatches ? Number(req.payload.maxMatches) : undefined;
      const result = runSearchRawDiskOperation(sessionId, deviceId, {
        query,
        encoding,
        maxMatches,
      });
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    if (req.operation === 'ComputeDiskEntropy') {
      const sessionId = String(req.payload.sessionId);
      const deviceId = String(req.payload.deviceId);
      const segmentCount = req.payload.segmentCount ? Number(req.payload.segmentCount) : 64;
      const result = runComputeDiskEntropyOperation(sessionId, deviceId, segmentCount);
      sendResponse({
        requestId: req.requestId,
        contractVersion: CONTRACT_VERSION,
        ok: true,
        result,
        durationMs: Date.now() - start,
        timestamp: new Date().toISOString(),
      });
      return;
    }

    replyError('INTERNAL_ERROR', `Operación desconocida: ${req.operation}`);
  } catch (err) {
    if (err instanceof ReadOnlyEngineError) {
      replyError(err.code, err.message, err.code !== 'READ_ONLY_VIOLATION');
    } else {
      replyError('INTERNAL_ERROR', err instanceof Error ? err.message : String(err), true);
    }
  }
});
