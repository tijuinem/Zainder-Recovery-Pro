import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {after, test} from 'node:test';
import {
  appendAuditLogs,
  createSessionRecord,
  getDb,
  getSessionDetail,
  replaceSessionAnalysis,
  saveTriageReport,
} from '../server/db.ts';
import {engineClient} from '../server/engine/engineClient.ts';
import {
  computeFileSha256,
  enumerateDevices,
  enumerateDevicesWithScope,
  extractFileOperation,
  extractMultipleFilesToZipOperation,
  previewFileOperation,
  runAcquireFastImageOperation,
  runCarveUnallocatedOperation,
  runDeepRetryImageOperation,
  runLogicalAnalysisOperation,
  runTriageOperation,
} from '../server/engine/engineCore.ts';
import {
  computeDiskEntropyOperation,
  searchRawDiskOperation,
} from '../server/engine/forensicTools.ts';
import {carveUnallocatedSpaceOperation} from '../server/engine/imagingAndCarving.ts';
import {performDeepPartitionAndMftScan} from '../server/engine/parsers/deepRecovery.ts';
import {extractNtfsFileContent, parseNtfsPartition} from '../server/engine/parsers/ntfsParser.ts';
import {parsePartitions} from '../server/engine/parsers/partitionParser.ts';
import {ReadOnlyBlockDevice, ReadOnlyEngineError} from '../server/engine/readOnlyDevice.ts';

after(() => {
  engineClient.shutdown();
});

test('1. Read-Only Enforcement: blocks writes and preserves exact source SHA-256 across full triage + analysis + extraction', () => {
  const {devices} = enumerateDevices();
  const ntfsDev = devices.find((d) => d.deviceId === 'lab-ntfs-gpt-01');
  assert.ok(ntfsDev, 'Sample NTFS device should exist');

  const shaBefore = computeFileSha256(ntfsDev.sourcePath);

  const blockDev = ReadOnlyBlockDevice.open(ntfsDev.sourcePath, {
    sessionId: 'test-ro',
    targetLabel: ntfsDev.displayName,
  });
  try {
    assert.throws(
      () => blockDev.writeAt(),
      (err: unknown) => err instanceof ReadOnlyEngineError && err.code === 'READ_ONLY_VIOLATION',
    );
  } finally {
    blockDev.close();
  }

  const triage = runTriageOperation('test-ro', ntfsDev.deviceId);
  const analysis = runLogicalAnalysisOperation('test-ro', ntfsDev.deviceId, triage.report.trimLikely);
  const deletedRes = analysis.files.find((f) => f.name === 'clave_respaldo_borrada.txt');
  assert.ok(deletedRes, 'Deleted resident NTFS file should be found');

  const tempOut = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-recover-'));
  try {
    // Reject extracting into source directory
    assert.throws(
      () => extractFileOperation('test-ro', ntfsDev.deviceId, deletedRes, path.dirname(ntfsDev.sourcePath)),
      (err: unknown) => err instanceof ReadOnlyEngineError && err.code === 'DESTINATION_SAME_AS_SOURCE',
    );

    const extracted = extractFileOperation('test-ro', ntfsDev.deviceId, deletedRes, tempOut);
    assert.ok(extracted.bytesWritten > 0);
    const recoveredText = fs.readFileSync(extracted.destinationPath, 'utf8');
    assert.match(recoveredText, /Token-LAB-2026-9941/);
  } finally {
    fs.rmSync(tempOut, {recursive: true, force: true});
  }

  const shaAfter = computeFileSha256(ntfsDev.sourcePath);
  assert.equal(shaAfter, shaBefore, 'Source image SHA-256 MUST remain byte-identical');
});

test('2. Level 0 Triage: recommends LEVEL_1_LOGICAL for healthy HDD, flags BitLocker/TRIM on NVMe, and blocks failing HDD (LEVEL_5)', () => {
  const healthy = runTriageOperation('test-t0-a', 'lab-ntfs-gpt-01');
  assert.equal(healthy.report.recommendedRoute, 'LEVEL_1_LOGICAL');
  assert.equal(healthy.report.allowDirectLogicalAnalysis, true);
  assert.equal(healthy.report.bitlockerDetected, false);

  const bitlocker = runTriageOperation('test-t0-b', 'lab-nvme-bitlocker-04');
  assert.equal(bitlocker.report.bitlockerDetected, true);
  assert.equal(bitlocker.report.trimLikely, true);
  assert.ok(bitlocker.report.advisories.some((a) => a.code === 'BITLOCKER_DETECTED'));
  assert.ok(bitlocker.report.advisories.some((a) => a.code === 'SSD_TRIM_LIMITATION'));

  const failing = runTriageOperation('test-t0-c', 'lab-failing-hdd-05');
  assert.equal(failing.report.recommendedRoute, 'LEVEL_5_LAB_REFERRAL');
  assert.equal(failing.report.overallRisk, 'CRITICO');
  assert.equal(failing.report.allowDirectLogicalAnalysis, false);
});

test('3. Level 1 NTFS Parser: parses GPT, active & deleted MFT records, and extracts non-resident deleted file', () => {
  const analysis = runLogicalAnalysisOperation('test-ntfs', 'lab-ntfs-gpt-01', false);
  assert.equal(analysis.partitions.length, 1);
  assert.equal(analysis.partitions[0].scheme, 'GPT');
  assert.equal(analysis.partitions[0].filesystemType, 'NTFS');

  const activeFile = analysis.files.find((f) => f.name === 'contrato_2026.txt');
  const deletedNonRes = analysis.files.find((f) => f.name === 'informe_confidencial_eliminado.txt');
  assert.ok(activeFile && !activeFile.isDeleted);
  assert.ok(deletedNonRes && deletedNonRes.isDeleted);
  assert.equal(deletedNonRes.fullPath, '/Proyectos/informe_confidencial_eliminado.txt');

  const tempOut = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-ntfs-'));
  try {
    const ext = extractFileOperation('test-ntfs', 'lab-ntfs-gpt-01', deletedNonRes, tempOut);
    const content = fs.readFileSync(ext.destinationPath, 'utf8');
    assert.match(content, /INFORME FORENSE CONFIDENCIAL/);
  } finally {
    fs.rmSync(tempOut, {recursive: true, force: true});
  }
});

test('4. Level 1 FAT32 Parser: parses MBR, LFN + 8.3 active and 0xE5 deleted files, and recovers payload', () => {
  const analysis = runLogicalAnalysisOperation('test-fat32', 'lab-fat32-usb-02', false);
  assert.equal(analysis.partitions.length, 1);
  assert.equal(analysis.partitions[0].filesystemType, 'FAT32');

  const deletedMd = analysis.files.find((f) => f.name === 'notas_borradas.md');
  const deletedPhotoIdx = analysis.files.find((f) => f.name === 'fotos_viaje_indice.txt');
  assert.ok(deletedMd && deletedMd.isDeleted);
  assert.ok(deletedPhotoIdx && deletedPhotoIdx.isDeleted);
  assert.equal(deletedPhotoIdx.fullPath, '/Fotos_Vacaciones/fotos_viaje_indice.txt');

  const tempOut = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-fat32-'));
  try {
    const ext = extractFileOperation('test-fat32', 'lab-fat32-usb-02', deletedMd, tempOut);
    const text = fs.readFileSync(ext.destinationPath, 'utf8');
    assert.match(text, /NOTAS PERSONALES BORRADAS/);
  } finally {
    fs.rmSync(tempOut, {recursive: true, force: true});
  }
});

test('5. Level 1 Corrupt exFAT & Fuzzing Resilience: handles FAT cycles and truncated entries without loops or crashes', () => {
  const analysis = runLogicalAnalysisOperation('test-exfat', 'lab-exfat-corrupt-03', true);
  assert.equal(analysis.partitions[0].filesystemType, 'EXFAT');
  assert.ok(analysis.files.some((f) => f.name === 'bitacora_sd.txt' && !f.isDeleted));
  assert.ok(analysis.files.some((f) => f.name === 'clip_0042_borrado.log' && f.isDeleted));

  const cyclicFile = analysis.files.find((f) => f.name === 'cadena_ciclica_corrupta.bin');
  assert.ok(cyclicFile);
  assert.ok(
    cyclicFile.warnings.some((w) => /Ciclo infinito/i.test(w)),
    'Should report cyclic FAT warning safely',
  );
  assert.ok(
    analysis.warnings.some((w) => /truncado/i.test(w)),
    'Should report truncated exFAT entry set safely',
  );

  // Synthetic EBR self-cycle fuzz test
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-fuzz-'));
  try {
    const corruptImg = path.join(tmpDir, 'ebr_cycle.img');
    const buf = Buffer.alloc(256 * 512);
    // MBR pointing to extended partition at LBA 10
    buf[446 + 4] = 0x0f;
    buf.writeUInt32LE(10, 446 + 8);
    buf.writeUInt32LE(200, 446 + 12);
    buf.writeUInt16LE(0xaa55, 510);

    // EBR at LBA 10 pointing back to itself (nextRel = 0 -> base + 0 = 10, or nextRel = 1 -> loop)
    const ebr1 = 10 * 512;
    buf[ebr1 + 462 + 4] = 0x05;
    buf.writeUInt32LE(5, ebr1 + 462 + 8);
    buf.writeUInt16LE(0xaa55, ebr1 + 510);

    const ebr2 = 15 * 512;
    buf[ebr2 + 462 + 4] = 0x05;
    buf.writeUInt32LE(0, ebr2 + 462 + 8); // self / zero
    buf.writeUInt16LE(0xaa55, ebr2 + 510);

    // Corrupt second EBR pointing back to LBA 15
    buf.writeUInt32LE(5, ebr2 + 462 + 8);
    fs.writeFileSync(corruptImg, buf);

    const dev = ReadOnlyBlockDevice.open(corruptImg, {sessionId: 'fuzz', targetLabel: 'ebr_cycle.img'});
    try {
      const parsed = parsePartitions(dev);
      assert.ok(parsed.warnings.some((w) => /Ciclo infinito/i.test(w)));
    } finally {
      dev.close();
    }
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }
});

test('6. Isolated Child Process IPC Contract + SQLite Persistence Round-Trip', async () => {
  const devices = await engineClient.invoke<ReturnType<typeof enumerateDevices>['devices']>(
    'EnumerateDevices',
    {},
  );
  assert.ok(devices.length >= 5);

  const sessionId = 'test-ipc-sql-01';
  const triageRes = await engineClient.invoke<{
    device: (typeof devices)[number];
    report: ReturnType<typeof runTriageOperation>['report'];
    auditLogs: ReturnType<typeof runTriageOperation>['auditLogs'];
  }>('RunTriage', {sessionId, deviceId: 'lab-ntfs-gpt-01'}, sessionId);

  const analysisRes = await engineClient.invoke<ReturnType<typeof runLogicalAnalysisOperation>>(
    'AnalyzeFilesystem',
    {sessionId, deviceId: 'lab-ntfs-gpt-01', trimLikely: false},
    sessionId,
  );

  const memDb = getDb(':memory:');
  createSessionRecord(
    memDb,
    {
      id: sessionId,
      deviceId: triageRes.device.deviceId,
      deviceName: triageRes.device.displayName,
      interfaceType: triageRes.device.interfaceType,
      capacityBytes: triageRes.device.capacityBytes,
      createdAt: triageRes.report.evaluatedAt,
      status: 'ANALISIS_COMPLETADO',
      recommendedRoute: triageRes.report.recommendedRoute,
      currentLevel: 1,
      partitionsFound: analysisRes.partitions.length,
      filesFound: analysisRes.files.length,
      deletedFilesFound: analysisRes.files.filter((f) => f.isDeleted).length,
    },
    triageRes.device,
  );
  saveTriageReport(memDb, triageRes.report);
  replaceSessionAnalysis(memDb, sessionId, analysisRes.partitions, analysisRes.files);
  appendAuditLogs(memDb, [...triageRes.auditLogs, ...analysisRes.auditLogs]);

  const detail = getSessionDetail(memDb, sessionId);
  assert.ok(detail);
  assert.equal(detail.partitions.length, 1);
  assert.ok(detail.files.some((f) => f.isDeleted && f.name === 'clave_respaldo_borrada.txt'));
  assert.ok(detail.auditLogs.length > 0);
  memDb.close();
});

test('7. Read-Only File Preview & Multi-File ZIP Bundle Recovery with Manifest SHA-256', () => {
  const {devices} = enumerateDevices();
  const ntfsDev = devices.find((d) => d.deviceId === 'lab-ntfs-gpt-01');
  assert.ok(ntfsDev);
  const shaBefore = computeFileSha256(ntfsDev.sourcePath);

  const analysis = runLogicalAnalysisOperation('test-zip-07', ntfsDev.deviceId, false);
  const recoverable = analysis.files.filter((f) => !f.isDirectory && (f.isResident || f.dataRuns.length > 0));
  assert.ok(recoverable.length >= 3);

  const deletedTarget = recoverable.find((f) => f.name === 'clave_respaldo_borrada.txt');
  assert.ok(deletedTarget);
  const preview = previewFileOperation('test-zip-07', ntfsDev.deviceId, deletedTarget);
  assert.equal(preview.isLikelyText, true);
  assert.match(preview.textPreview, /Token-LAB-2026-9941/);
  assert.ok(preview.hexLines.length > 0);

  const tempOut = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-zip-'));
  try {
    const zipRes = extractMultipleFilesToZipOperation('test-zip-07', ntfsDev.deviceId, recoverable, tempOut);
    assert.ok(zipRes.bytesWritten > 100);
    const zipBytes = fs.readFileSync(zipRes.destinationPath);
    // Verify PK\x03\x04 ZIP header & embedded manifest
    assert.equal(zipBytes.readUInt32LE(0), 0x04034b50);
    assert.ok(zipBytes.includes(Buffer.from('_MANIFIESTO_SHA256.txt', 'utf8')));
  } finally {
    fs.rmSync(tempOut, {recursive: true, force: true});
  }

  assert.equal(computeFileSha256(ntfsDev.sourcePath), shaBefore);
});

test('8. Cluster Collision Detection, VolumeGeometry Extraction & LEVEL_3_DEEP_IMAGE Triage Route', () => {
  const triage = runTriageOperation('test-deg-08', 'lab-degraded-hdd-06');
  assert.equal(triage.report.recommendedRoute, 'LEVEL_3_DEEP_IMAGE');
  assert.equal(triage.report.requiresExplicitRiskAck, true);
  assert.equal(triage.report.allowDirectLogicalAnalysis, true);

  const analysis = runLogicalAnalysisOperation('test-deg-08', 'lab-degraded-hdd-06', false);
  assert.equal(analysis.partitions.length, 1);
  assert.equal(analysis.partitions[0].volumeGeometry?.bytesPerCluster, 4096);
  assert.equal(analysis.partitions[0].volumeGeometry?.metadataLabel, '$MFT');
  assert.ok((analysis.partitions[0].volumeGeometry?.metadataStartLba ?? 0) > analysis.partitions[0].startLba);

  const overwritten = analysis.files.find((f) => f.name === 'borrador_sobrescrito.txt');
  const intact = analysis.files.find((f) => f.name === 'borrador_intacto.txt');
  assert.ok(overwritten && overwritten.isDeleted);
  assert.equal(overwritten.recoveryConfidence, 'NULA');
  assert.match(overwritten.confidenceReason, /contabilidad_actual\.csv/);
  assert.ok(overwritten.warnings.some((w) => /Colisión de clústeres/i.test(w)));

  assert.ok(intact && intact.isDeleted);
  assert.equal(intact.recoveryConfidence, 'MEDIA');
});

test('9. Valid MBR + EBR Extended Chain Parsing & Multi-Partition Collision Isolation', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-ebr-'));
  try {
    const imgPath = path.join(tmpDir, 'valid_ebr.img');
    const buf = Buffer.alloc(4096 * 512);
    // Primary partition 0 (NTFS VBR placeholder) at LBA 64, 500 sectors
    buf[446 + 4] = 0x07;
    buf.writeUInt32LE(64, 446 + 8);
    buf.writeUInt32LE(500, 446 + 12);
    buf.write('NTFS    ', 64 * 512 + 3, 'ascii');
    buf.writeUInt16LE(512, 64 * 512 + 11);
    buf[64 * 512 + 13] = 8;

    // Extended partition 0x0F starting at LBA 1000
    buf[462 + 4] = 0x0f;
    buf.writeUInt32LE(1000, 462 + 8);
    buf.writeUInt32LE(2000, 462 + 12);
    buf.writeUInt16LE(0xaa55, 510);

    // EBR at LBA 1000 -> logical FAT32 at 1000 + 63 = LBA 1063
    const ebrOff = 1000 * 512;
    buf[ebrOff + 446 + 4] = 0x0c;
    buf.writeUInt32LE(63, ebrOff + 446 + 8);
    buf.writeUInt32LE(1000, ebrOff + 446 + 12);
    buf.writeUInt16LE(0xaa55, ebrOff + 510);
    buf.write('FAT32   ', 1063 * 512 + 82, 'ascii');
    buf.writeUInt16LE(512, 1063 * 512 + 11);
    buf[1063 * 512 + 13] = 8;
    buf.writeUInt16LE(32, 1063 * 512 + 14);

    fs.writeFileSync(imgPath, buf);
    const dev = ReadOnlyBlockDevice.open(imgPath, {sessionId: 'ebr-ok', targetLabel: 'valid_ebr.img'});
    try {
      const parsed = parsePartitions(dev);
      assert.equal(parsed.partitions.length, 2);
      assert.equal(parsed.partitions[0].filesystemType, 'NTFS');
      assert.equal(parsed.partitions[1].filesystemType, 'FAT32');
      assert.equal(parsed.partitions[1].startLba, 1063);
      assert.equal(parsed.warnings.length, 0);
    } finally {
      dev.close();
    }
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }
});

test('10. Fragmented NTFS Multi-Run with Negative Signed Delta LCN Reassembly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-ntfs-frag-'));
  try {
    const imgPath = path.join(tmpDir, 'frag_ntfs.img');
    const totalSectors = 2048;
    const img = Buffer.alloc(totalSectors * 512);
    // Superfloppy NTFS at LBA 0
    img.write('NTFS    ', 3, 'ascii');
    img.writeUInt16LE(512, 11);
    img[13] = 2; // 1024B per cluster
    img.writeBigUInt64LE(BigInt(totalSectors - 1), 40);
    img.writeBigUInt64LE(4n, 48); // $MFT at LCN 4 (offset 4096)
    img.writeInt8(-10, 64); // 1024B MFT records
    img.writeUInt16LE(0xaa55, 510);

    // Build MFT#5 (root) and MFT#12 (deleted fragmented file: LCN 28 len 1, then delta -4 => LCN 24 len 1)
    const partA = Buffer.alloc(1024, 0x41); // 'AAAA...'
    const partB = Buffer.alloc(500, 0x42);  // 'BBBB...'
    partA.copy(img, 28 * 1024);
    partB.copy(img, 24 * 1024);

    const buildRec = (_num: number, inUse: boolean, isDir: boolean, name: string, includeFrag: boolean) => {
      const r = Buffer.alloc(1024);
      r.write('FILE', 0, 'ascii');
      r.writeUInt16LE(48, 4);
      r.writeUInt16LE(3, 6);
      r.writeUInt16LE(56, 20);
      r.writeUInt16LE((inUse ? 1 : 0) | (isDir ? 2 : 0), 22);
      r.writeUInt16LE(1, 48);
      let off = 56;
      const nb = Buffer.from(name, 'utf16le');
      const fnAttrLen = Math.ceil((24 + 66 + nb.length) / 8) * 8;
      r.writeUInt32LE(0x30, off);
      r.writeUInt32LE(fnAttrLen, off + 4);
      r.writeUInt32LE(66 + nb.length, off + 16);
      r.writeUInt16LE(24, off + 20);
      r.writeUInt32LE(5, off + 24);
      r.writeBigUInt64LE(1524n, off + 24 + 48);
      r[off + 24 + 64] = name.length;
      r[off + 24 + 65] = 1;
      nb.copy(r, off + 24 + 66);
      off += fnAttrLen;

      if (includeFrag) {
        // Non-resident 0x80 with 2 runs: (0x11, len=1, off=+28) and (0x11, len=1, off=-4 [0xFC])
        const attrLen = 72;
        r.writeUInt32LE(0x80, off);
        r.writeUInt32LE(attrLen, off + 4);
        r[off + 8] = 1;
        r.writeUInt16LE(64, off + 32);
        r.writeBigUInt64LE(1524n, off + 48);
        r[off + 64] = 0x11;
        r[off + 65] = 1;
        r[off + 66] = 28;
        r[off + 67] = 0x11;
        r[off + 68] = 1;
        r[off + 69] = 0xfc; // signed -4
        r[off + 70] = 0x00;
        off += attrLen;
      }
      r.writeUInt32LE(0xffffffff, off);
      r.writeUInt16LE(r.readUInt16LE(510), 50);
      r.writeUInt16LE(r.readUInt16LE(1022), 52);
      r.writeUInt16LE(1, 510);
      r.writeUInt16LE(1, 1022);
      return r;
    };

    const mftOff = 4 * 1024;
    buildRec(5, true, true, '.', false).copy(img, mftOff + 5 * 1024);
    buildRec(12, false, false, 'fragmentado_borrado.bin', true).copy(img, mftOff + 12 * 1024);
    fs.writeFileSync(imgPath, img);

    const dev = ReadOnlyBlockDevice.open(imgPath, {sessionId: 'frag', targetLabel: 'frag_ntfs.img'});
    try {
      const parts = parsePartitions(dev);
      assert.equal(parts.partitions.length, 1);
      const ntfs = parseNtfsPartition(dev, parts.partitions[0], false);
      const fragFile = ntfs.files.find((f) => f.name === 'fragmentado_borrado.bin');
      assert.ok(fragFile && fragFile.isDeleted);
      assert.equal(fragFile.dataRuns.length, 2);
      assert.equal(fragFile.dataRuns[0].lcn, 28);
      assert.equal(fragFile.dataRuns[1].lcn, 24);
      const payload = extractNtfsFileContent(dev, fragFile);
      assert.equal(payload.length, 1524);
      assert.equal(payload.subarray(0, 1024).toString('ascii'), 'A'.repeat(1024));
      assert.equal(payload.subarray(1024, 1524).toString('ascii'), 'B'.repeat(500));
    } finally {
      dev.close();
    }
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }
});

test('11. Level 2 Fast Imaging + Level 3 Deep Split/Reverse Retry + Level 4 Carving Pipeline', () => {
  const {devices} = enumerateDevices();
  const deg = devices.find((d) => d.deviceId === 'lab-degraded-hdd-06');
  assert.ok(deg);
  const shaBefore = computeFileSha256(deg.sourcePath);

  const tmpImgOut = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-lvl23-'));
  const tmpCarveOut = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-lvl4-'));
  try {
    // Level 2 Fast Pass: skips slow & bad blocks
    const fast = runAcquireFastImageOperation('test-l234', 'lab-degraded-hdd-06', {
      blockSizeSectors: 64,
      customOutputDir: tmpImgOut,
    });
    assert.equal(fast.imageRecord.mode, 'LEVEL_2_FAST');
    assert.ok(fast.imageRecord.pendingSectors > 0);
    assert.ok(fast.imageRecord.badSectors > 0);
    assert.ok(fs.existsSync(fast.imageRecord.imagePath));

    // Level 3 Deep Pass: split + reverse + retry rescues slow zones (leaving only 2 permanent bad sectors)
    const deep = runDeepRetryImageOperation('test-l234', 'lab-degraded-hdd-06', {
      maxRetries: 3,
      splitPass: true,
      reversePass: true,
      customOutputDir: tmpImgOut,
    });
    assert.equal(deep.imageRecord.mode, 'LEVEL_3_DEEP');
    assert.equal(deep.imageRecord.pendingSectors, 0);
    assert.equal(deep.imageRecord.badSectors, 2);
    assert.ok(deep.imageRecord.passesCompleted.includes('SPLIT_PASS'));
    assert.ok(deep.imageRecord.passesCompleted.includes('REVERSE_PASS'));

    // Verify LBA 2306 inside the rescued slow zone now contains the real PDF header in the clone image
    const cloneFd = fs.openSync(deep.imageRecord.imagePath, 'r');
    const peekBuf = Buffer.alloc(16);
    fs.readSync(cloneFd, peekBuf, 0, 16, 2306 * 512);
    fs.closeSync(cloneFd);
    assert.equal(peekBuf.subarray(0, 7).toString('ascii'), '%PDF-1.');

    // Level 4 Carving: extract orphaned signatures into separate destination
    const carved = runCarveUnallocatedOperation('test-l234', 'lab-degraded-hdd-06', {
      signatures: ['PNG', 'JPEG', 'PDF'],
      preferCloneImage: false,
      customOutputDir: tmpCarveOut,
    });
    assert.ok(carved.carvedFiles.some((c) => c.signatureId === 'PDF' && c.startLba === 2306 && c.hasValidFooter));
    assert.ok(carved.carvedFiles.some((c) => c.signatureId === 'PNG' && c.hasValidFooter));
    assert.ok(carved.carvedFiles.some((c) => c.signatureId === 'JPEG' && c.hasValidFooter));
  } finally {
    fs.rmSync(tmpImgOut, {recursive: true, force: true});
    fs.rmSync(tmpCarveOut, {recursive: true, force: true});
  }

  assert.equal(computeFileSha256(deg.sourcePath), shaBefore, 'Source image MUST remain byte-identical across Levels 2-4');
});

test('12. Deep Recovery: recovers wiped-MBR NTFS partition and orphaned $MFT FILE records', () => {
  const sysScope = enumerateDevicesWithScope('system');
  assert.ok(sysScope.devices.every((d) => !d.isSampleLabImage), 'system scope must not return lab samples');

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zr-deep-'));
  try {
    const imgPath = path.join(tmpDir, 'wiped_mbr.img');
    const totalSectors = 2048;
    const img = Buffer.alloc(totalSectors * 512);

    // Put valid NTFS VBR at LBA 128 WITHOUT any MBR entry at LBA 0 (simulates quick wipe/format)
    const vbrOff = 128 * 512;
    img.write('NTFS    ', vbrOff + 3, 'ascii');
    img.writeUInt16LE(512, vbrOff + 11);
    img[vbrOff + 13] = 2; // 1024B clusters
    img.writeBigUInt64LE(1024n, vbrOff + 40);
    img.writeBigUInt64LE(4n, vbrOff + 48);
    img.writeInt8(-10, vbrOff + 64);
    img.writeUInt16LE(0xaa55, vbrOff + 510);

    // Write an orphaned raw MFT FILE record at LBA 600 with resident file 'huerfano_mft.txt'
    const mftOff = 600 * 512;
    img.write('FILE', mftOff, 'ascii');
    img.writeUInt16LE(48, mftOff + 4);
    img.writeUInt16LE(3, mftOff + 6);
    img.writeUInt16LE(56, mftOff + 20);
    img.writeUInt16LE(0x0000, mftOff + 22); // deleted file
    img.writeUInt32LE(77, mftOff + 44);
    let off = mftOff + 56;
    const fname = 'huerfano_mft.txt';
    const nb = Buffer.from(fname, 'utf16le');
    const fnAttrLen = Math.ceil((24 + 66 + nb.length) / 8) * 8;
    img.writeUInt32LE(0x30, off);
    img.writeUInt32LE(fnAttrLen, off + 4);
    img.writeUInt32LE(66 + nb.length, off + 16);
    img.writeUInt16LE(24, off + 20);
    img.writeUInt32LE(5, off + 24);
    img.writeBigUInt64LE(12n, off + 24 + 48);
    img[off + 24 + 64] = fname.length;
    img[off + 24 + 65] = 1;
    nb.copy(img, off + 24 + 66);
    off += fnAttrLen;

    const payload = Buffer.from('RESCATE-MFT!', 'utf8');
    img.writeUInt32LE(0x80, off);
    img.writeUInt32LE(40, off + 4);
    img[off + 8] = 0; // resident
    img.writeUInt32LE(payload.length, off + 16);
    img.writeUInt16LE(24, off + 20);
    payload.copy(img, off + 24);
    off += 40;
    img.writeUInt32LE(0xffffffff, off);

    fs.writeFileSync(imgPath, img);
    const dev = ReadOnlyBlockDevice.open(imgPath, {sessionId: 'deep-test', targetLabel: 'wiped_mbr.img'});
    try {
      const initialParts = parsePartitions(dev);
      assert.equal(initialParts.partitions.length, 0);

      const scan = performDeepPartitionAndMftScan(dev, initialParts.partitions, []);
      assert.ok(scan.deepScan.lostPartitions.some((p) => p.startLba === 128 && p.filesystemType === 'NTFS'));
      assert.equal(scan.deepScan.importedPartitionsCount, 1);
      assert.ok(scan.deepScan.orphanMftCount >= 1);
      const orphan = scan.newOrphanFiles.find((f) => f.name === 'huerfano_mft.txt');
      assert.ok(orphan);
      assert.equal(orphan.fullPath, '/__MFT_Huerfanos/huerfano_mft.txt');
      assert.equal(Buffer.from(orphan.residentBase64 ?? '', 'base64').toString('utf8'), 'RESCATE-MFT!');
    } finally {
      dev.close();
    }
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }
});

test('13. Forensic Tools: Raw UTF-16LE/HEX search, Shannon entropy profiling, and expanded 15-signature carving', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'zr-tools-'));
  const carveOut = fs.mkdtempSync(path.join(os.tmpdir(), 'zr-carve15-'));
  try {
    const imgPath = path.join(tmpDir, 'signatures_tools.img');
    const img = Buffer.alloc(1024 * 512);

    // UTF-16LE string at LBA 10
    Buffer.from('CONTRATO_SECRETO', 'utf16le').copy(img, 10 * 512 + 12);

    // GIF89a at LBA 40 ending with 0x3B
    const gifOff = 40 * 512;
    Buffer.from('GIF89a\x01\x00\x01\x00\x00\x00\x00,\x00\x00\x00\x00\x01\x00\x01\x00\x00\x02\x02D\x01\x00;', 'binary').copy(img, gifOff);

    // WAV (RIFF + size + WAVE) at LBA 80
    const wavOff = 80 * 512;
    Buffer.from('RIFF', 'ascii').copy(img, wavOff);
    img.writeUInt32LE(200, wavOff + 4);
    Buffer.from('WAVEfmt ', 'ascii').copy(img, wavOff + 8);

    // DOCX ZIP header at LBA 120 containing word/document.xml
    const docxOff = 120 * 512;
    img.writeUInt32LE(0x04034b50, docxOff);
    Buffer.from('word/document.xml', 'ascii').copy(img, docxOff + 30);
    // EOCD within scan window
    img.writeUInt32LE(0x06054b50, docxOff + 128);
    img.writeUInt16LE(0, docxOff + 128 + 20);

    // PE/EXE at LBA 160
    const exeOff = 160 * 512;
    img.write('MZ', exeOff, 'ascii');
    img.writeUInt32LE(0x80, exeOff + 0x3c);
    img.write('PE\0\0', exeOff + 0x80, 'ascii');
    img.writeUInt16LE(0x8664, exeOff + 0x84);

    // High-entropy block near end (LBA 800..900)
    for (let i = 800 * 512; i < 900 * 512; i++) {
      img[i] = (i * 131 + 17) & 0xff;
    }

    fs.writeFileSync(imgPath, img);
    const devMeta = {
      deviceId: 'test-tools-dev',
      displayName: 'signatures_tools.img',
      model: 'RAW Test',
      serialNumber: 'TST-1',
      interfaceType: 'RAW_IMAGE' as const,
      capacityBytes: img.length,
      sectorSize: 512,
      totalSectors: 1024,
      sourcePath: imgPath,
      isSampleLabImage: false,
      isReadOnlyVerified: true,
      description: 'Test',
    };

    const utfMatches = searchRawDiskOperation('t13', devMeta, {
      query: 'CONTRATO_SECRETO',
      encoding: 'UTF16LE',
    });
    assert.ok(utfMatches.matches.some((m) => m.lba === 10));

    const hexMatches = searchRawDiskOperation('t13', devMeta, {
      query: '47 49 46 38 39 61',
      encoding: 'HEX',
    });
    assert.ok(hexMatches.matches.some((m) => m.lba === 40));

    const ent = computeDiskEntropyOperation('t13', devMeta, {segmentCount: 16});
    assert.equal(ent.segments.length, 16);
    assert.equal(ent.segments[4].classification, 'ZERO_TRIM');
    assert.ok(ent.segments[13].shannonEntropy > 7.2);

    const carved = carveUnallocatedSpaceOperation('t13', devMeta, {
      signatures: ['GIF', 'WAV', 'DOCX', 'EXE'],
      preferCloneImage: false,
      customOutputDir: carveOut,
    });
    assert.ok(carved.carvedFiles.some((c) => c.signatureId === 'GIF' && c.startLba === 40 && c.hasValidFooter));
    assert.ok(carved.carvedFiles.some((c) => c.signatureId === 'WAV' && c.startLba === 80 && c.hasValidFooter));
    assert.ok(carved.carvedFiles.some((c) => c.signatureId === 'DOCX' && c.startLba === 120));
    assert.ok(carved.carvedFiles.some((c) => c.signatureId === 'EXE' && c.startLba === 160));
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
    fs.rmSync(carveOut, {recursive: true, force: true});
  }
});


