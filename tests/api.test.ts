import assert from 'node:assert/strict';
import http from 'node:http';
import {after, before, test} from 'node:test';
import express from 'express';
import {engineClient} from '../server/engine/engineClient.ts';
import {createApiRouter} from '../server/routes.ts';
import type {SessionDetail} from '../shared/contract.ts';

let server: http.Server;
let baseUrl = '';

before(async () => {
  const app = express();
  app.use(express.json());
  app.use('/api', createApiRouter());
  await new Promise<void>((resolve) => {
    server = app.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      if (addr && typeof addr === 'object') {
        baseUrl = `http://127.0.0.1:${addr.port}/api`;
      }
      resolve();
    });
  });
});

after(async () => {
  engineClient.shutdown();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

test('HTTP Integration: full Level 0 -> Level 1 -> Preview -> Recovery -> Report -> Delete workflow', async () => {
  // 1. Enumerate devices
  const devRes = await fetch(`${baseUrl}/devices`);
  assert.equal(devRes.status, 200);
  const devJson = (await devRes.json()) as {devices: Array<{deviceId: string}>};
  assert.ok(devJson.devices.some((d) => d.deviceId === 'lab-ntfs-gpt-01'));

  // 2. Create session & run Level 0 triage
  const createRes = await fetch(`${baseUrl}/sessions`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({deviceId: 'lab-ntfs-gpt-01'}),
  });
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as SessionDetail;
  const sessionId = created.session.id;
  assert.equal(created.triage?.recommendedRoute, 'LEVEL_1_LOGICAL');

  // 3. Run Level 1 logical analysis
  const analyzeRes = await fetch(`${baseUrl}/sessions/${sessionId}/analyze`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({acknowledgeRisk: false}),
  });
  assert.equal(analyzeRes.status, 200);
  const analyzed = (await analyzeRes.json()) as SessionDetail;
  assert.equal(analyzed.partitions.length, 1);
  const deletedFile = analyzed.files.find((f) => f.isDeleted && f.id !== undefined);
  assert.ok(deletedFile && deletedFile.id);

  // 4. Inspect LBA 0 hex dump
  const hexRes = await fetch(`${baseUrl}/sessions/${sessionId}/sector?lba=0&count=1`);
  assert.equal(hexRes.status, 200);
  const hexJson = (await hexRes.json()) as {bytesRead: number; detectedSignatures: string[]};
  assert.equal(hexJson.bytesRead, 512);
  assert.ok(hexJson.detectedSignatures.length > 0);

  // 5. Read-only file preview
  const prevRes = await fetch(`${baseUrl}/sessions/${sessionId}/files/${deletedFile.id}/preview`);
  assert.equal(prevRes.status, 200);
  const prevJson = (await prevRes.json()) as {isLikelyText: boolean; textPreview: string};
  assert.equal(prevJson.isLikelyText, true);

  // 6. Export single file & ZIP bundle
  const recRes = await fetch(`${baseUrl}/sessions/${sessionId}/recover`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({fileEntryId: deletedFile.id}),
  });
  assert.equal(recRes.status, 201);

  const zipRes = await fetch(`${baseUrl}/sessions/${sessionId}/recover-bundle`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({fileEntryIds: [deletedFile.id]}),
  });
  assert.equal(zipRes.status, 201);

  // 7. Export printable forensic report & verify SHA-256 integrity
  const repRes = await fetch(`${baseUrl}/sessions/${sessionId}/report`);
  assert.equal(repRes.status, 200);
  const repText = await repRes.text();
  assert.match(repText, /ZAINDER RECOVERY PRO/);
  assert.match(repText, /NIVEL 0: TRIAJE DE ESTABILIDAD/);
  assert.match(repText, /SHA-256 origen:/);
  assert.match(repText, /Cluster=4096B/);

  const intRes = await fetch(`${baseUrl}/sessions/${sessionId}/verify-integrity`, {method: 'POST'});
  assert.equal(intRes.status, 200);
  const intJson = (await intRes.json()) as {
    initialSha256: string;
    currentSha256: string;
    intact: boolean;
  };
  assert.equal(intJson.intact, true);
  assert.equal(intJson.initialSha256, intJson.currentSha256);

  // 8. Delete test session cleanly
  const delRes = await fetch(`${baseUrl}/sessions/${sessionId}`, {method: 'DELETE'});
  assert.equal(delRes.status, 200);
});

test('HTTP Integration: safety gate blocks mechanical failing HDD and protects lab images from deletion', async () => {
  const protRes = await fetch(`${baseUrl}/devices/uploaded/lab-ntfs-gpt-01`, {method: 'DELETE'});
  assert.equal(protRes.status, 404);

  const createRes = await fetch(`${baseUrl}/sessions`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({deviceId: 'lab-failing-hdd-05'}),
  });
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as SessionDetail;
  const sessionId = created.session.id;
  assert.equal(created.triage?.recommendedRoute, 'LEVEL_5_LAB_REFERRAL');

  const analyzeRes = await fetch(`${baseUrl}/sessions/${sessionId}/analyze`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({acknowledgeRisk: true}),
  });
  assert.equal(analyzeRes.status, 409);

  // Also blocks Level 2 & Level 3 software imaging on failing mechanical drive
  const imgFastBlocked = await fetch(`${baseUrl}/sessions/${sessionId}/image-fast`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({blockSizeSectors: 64}),
  });
  assert.equal(imgFastBlocked.status, 409);

  const imgDeepBlocked = await fetch(`${baseUrl}/sessions/${sessionId}/image-deep`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({maxRetries: 3}),
  });
  assert.equal(imgDeepBlocked.status, 409);

  // Register Level 5 Lab Referral Custody
  const refRes = await fetch(`${baseUrl}/sessions/${sessionId}/lab-referral`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({
      ticketCode: 'LAB-CUST-99',
      targetLab: 'Sala Limpia ISO-5 Madrid',
      operatorNote: 'Ruidos de cabezal confirmados.',
      reason: 'Fallo mecánico crítico SMART',
    }),
  });
  assert.equal(refRes.status, 201);
  const refDetail = (await refRes.json()) as SessionDetail;
  assert.equal(refDetail.labReferral?.ticketCode, 'LAB-CUST-99');
  assert.equal(refDetail.session.status, 'DERIVADO_LAB');

  const repRes = await fetch(`${baseUrl}/sessions/${sessionId}/report`);
  assert.equal(repRes.status, 200);
  const repText = await repRes.text();
  assert.match(repText, /LAB-CUST-99/);

  await fetch(`${baseUrl}/sessions/${sessionId}`, {method: 'DELETE'});
});

test('HTTP Integration: Level 2 -> Level 3 -> Level 4 Carving pipeline over degraded HDD', async () => {
  const createRes = await fetch(`${baseUrl}/sessions`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({deviceId: 'lab-degraded-hdd-06'}),
  });
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as SessionDetail;
  const sessionId = created.session.id;

  // Level 2: Fast Pass
  const fastRes = await fetch(`${baseUrl}/sessions/${sessionId}/image-fast`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({blockSizeSectors: 64}),
  });
  assert.equal(fastRes.status, 200);
  const fastDetail = (await fastRes.json()) as SessionDetail;
  assert.equal(fastDetail.diskImage?.mode, 'LEVEL_2_FAST');
  assert.ok((fastDetail.diskImage?.pendingSectors ?? 0) > 0);
  assert.ok((fastDetail.diskImage?.badSectors ?? 0) > 0);

  // Level 3: Deep Split + Reverse + Retry Pass
  const deepRes = await fetch(`${baseUrl}/sessions/${sessionId}/image-deep`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({maxRetries: 3, splitPass: true, reversePass: true}),
  });
  assert.equal(deepRes.status, 200);
  const deepDetail = (await deepRes.json()) as SessionDetail;
  assert.equal(deepDetail.diskImage?.mode, 'LEVEL_3_DEEP');
  assert.equal(deepDetail.diskImage?.pendingSectors, 0);
  assert.equal(deepDetail.diskImage?.badSectors, 2);

  // Level 4: Signature Carving over isolated clone
  const carveRes = await fetch(`${baseUrl}/sessions/${sessionId}/carve`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({signatures: ['PNG', 'JPEG', 'PDF'], preferCloneImage: true}),
  });
  assert.equal(carveRes.status, 200);
  const carveDetail = (await carveRes.json()) as SessionDetail;
  assert.ok(carveDetail.carvedFiles.length >= 3);
  assert.ok(carveDetail.carvedFiles.some((c) => c.signatureId === 'PDF' && c.hasValidFooter));
  assert.ok(carveDetail.carvedFiles.some((c) => c.signatureId === 'PNG' && c.hasValidFooter));
  assert.ok(carveDetail.carvedFiles.some((c) => c.signatureId === 'JPEG' && c.hasValidFooter));

  const carveZipRes = await fetch(`${baseUrl}/sessions/${sessionId}/carve-zip`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({}),
  });
  assert.equal(carveZipRes.status, 201);
  const carveZipJson = (await carveZipRes.json()) as {downloadUrl: string; bytesWritten: number};
  assert.ok(carveZipJson.bytesWritten > 100);

  await fetch(`${baseUrl}/sessions/${sessionId}`, {method: 'DELETE'});
});

test('HTTP Integration: system scope, optional-imaging direct carving, deep-scan, raw search, and Shannon entropy', async () => {
  const sysRes = await fetch(`${baseUrl}/devices?scope=system`);
  assert.equal(sysRes.status, 200);
  const sysJson = (await sysRes.json()) as {
    devices: Array<{isSampleLabImage: boolean}>;
    systemVolumes: Array<{mountPoint: string}>;
  };
  assert.ok(Array.isArray(sysJson.devices));
  assert.ok(sysJson.devices.every((d) => !d.isSampleLabImage));
  assert.ok(Array.isArray(sysJson.systemVolumes));

  const contractRes = await fetch(`${baseUrl}/contract`);
  assert.equal(contractRes.status, 200);
  const contractJson = (await contractRes.json()) as {brand: string; operations: string[]};
  assert.equal(contractJson.brand, 'Zainder Recovery Pro');
  assert.ok(contractJson.operations.includes('ScanLostPartitionsAndDeepMft'));

  // Optional imaging bypass: go straight from Level 0 to Level 4 carving O_RDONLY without Level 2/3 image
  const createRes = await fetch(`${baseUrl}/sessions`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({deviceId: 'lab-degraded-hdd-06'}),
  });
  assert.equal(createRes.status, 201);
  const created = (await createRes.json()) as SessionDetail;
  const sessionId = created.session.id;

  const directCarveRes = await fetch(`${baseUrl}/sessions/${sessionId}/carve`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({signatures: ['PNG', 'PDF'], preferCloneImage: false}),
  });
  assert.equal(directCarveRes.status, 200);
  const directCarveDetail = (await directCarveRes.json()) as SessionDetail;
  assert.equal(directCarveDetail.diskImage, null);
  assert.ok(directCarveDetail.carvedFiles.length >= 2);
  assert.ok(directCarveDetail.carvedFiles.every((c) => c.sourceKind === 'SOURCE_READ_ONLY'));

  // Deep scan (lost partitions + orphan MFT)
  const deepScanRes = await fetch(`${baseUrl}/sessions/${sessionId}/deep-scan`, {
    method: 'POST',
  });
  assert.equal(deepScanRes.status, 200);
  const deepScanJson = (await deepScanRes.json()) as {
    deepScan: {lostPartitions: unknown[]; orphanMftCount: number};
    detail: SessionDetail;
  };
  assert.ok(deepScanJson.deepScan.lostPartitions.length >= 1);

  // Raw Search (ASCII + HEX)
  const searchRes = await fetch(`${baseUrl}/sessions/${sessionId}/search`, {
    method: 'POST',
    headers: {'Content-Type': 'application/json'},
    body: JSON.stringify({query: '%PDF-1.', encoding: 'ASCII', maxMatches: 10}),
  });
  assert.equal(searchRes.status, 200);
  const searchJson = (await searchRes.json()) as {matches: Array<{lba: number}>; scannedBytes: number};
  assert.ok(searchJson.scannedBytes > 0);
  assert.ok(searchJson.matches.some((m) => m.lba === 2306));

  // Entropy Map
  const entRes = await fetch(`${baseUrl}/sessions/${sessionId}/entropy?segments=32`);
  assert.equal(entRes.status, 200);
  const entJson = (await entRes.json()) as {
    segments: Array<{segmentIndex: number; shannonEntropy: number}>;
    averageEntropy: number;
  };
  assert.equal(entJson.segments.length, 32);
  assert.ok(entJson.averageEntropy >= 0 && entJson.averageEntropy <= 8);

  await fetch(`${baseUrl}/sessions/${sessionId}`, {method: 'DELETE'});
});

