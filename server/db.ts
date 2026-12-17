import Database from 'better-sqlite3';
import fs from 'node:fs';
import path from 'node:path';
import type {
  AuditLogEntry,
  CarvedFileEntry,
  DiskDevice,
  DiskImageRecord,
  IntegrityVerification,
  LabReferralRecord,
  PartitionInfo,
  RecoveredFileEntry,
  RecoveryExportRecord,
  SessionDetail,
  SessionSummary,
  TriageReport,
} from '../shared/contract.ts';

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DB_PATH = path.join(DATA_DIR, 'sectorguard.db');

let dbInstance: Database.Database | null = null;

export function getDb(customPath?: string): Database.Database {
  if (dbInstance && !customPath) {
    return dbInstance;
  }

  const targetPath = customPath ?? DB_PATH;
  if (targetPath !== ':memory:') {
    fs.mkdirSync(path.dirname(targetPath), {recursive: true});
  }

  const db = new Database(targetPath);
  db.pragma('journal_mode = WAL');
  db.pragma('foreign_keys = ON');

  db.exec(`
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY,
      device_id TEXT NOT NULL,
      device_name TEXT NOT NULL,
      interface_type TEXT NOT NULL,
      capacity_bytes INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      status TEXT NOT NULL,
      recommended_route TEXT NOT NULL,
      current_level INTEGER NOT NULL DEFAULT 0,
      device_snapshot_json TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS triage_reports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id TEXT NOT NULL UNIQUE,
      device_id TEXT NOT NULL,
      evaluated_at TEXT NOT NULL,
      overall_risk TEXT NOT NULL,
      recommended_route TEXT NOT NULL,
      recommendation_headline TEXT NOT NULL,
      recommendation_detail TEXT NOT NULL,
      allow_direct_logical INTEGER NOT NULL,
      requires_explicit_ack INTEGER NOT NULL,
      bitlocker_detected INTEGER NOT NULL,
      trim_likely INTEGER NOT NULL,
      mechanical_symptoms INTEGER NOT NULL,
      stability_summary TEXT NOT NULL,
      report_json TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS partitions (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id TEXT NOT NULL,
      partition_index INTEGER NOT NULL,
      scheme TEXT NOT NULL,
      start_lba INTEGER NOT NULL,
      sector_count INTEGER NOT NULL,
      size_bytes INTEGER NOT NULL,
      type_code TEXT NOT NULL,
      type_description TEXT NOT NULL,
      filesystem_type TEXT NOT NULL,
      volume_label TEXT NOT NULL,
      is_bootable INTEGER NOT NULL,
      is_encrypted INTEGER NOT NULL,
      parse_warnings_json TEXT NOT NULL,
      volume_geometry_json TEXT,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS file_entries (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id TEXT NOT NULL,
      partition_index INTEGER NOT NULL,
      filesystem_type TEXT NOT NULL,
      record_id TEXT NOT NULL,
      parent_record_id TEXT NOT NULL,
      name TEXT NOT NULL,
      full_path TEXT NOT NULL,
      is_directory INTEGER NOT NULL,
      is_deleted INTEGER NOT NULL,
      size_bytes INTEGER NOT NULL,
      created_utc TEXT,
      modified_utc TEXT,
      recovery_confidence TEXT NOT NULL,
      confidence_reason TEXT NOT NULL,
      is_resident INTEGER NOT NULL,
      data_runs_json TEXT NOT NULL,
      resident_base64 TEXT,
      warnings_json TEXT NOT NULL,
      category TEXT,
      detected_signature_mismatch TEXT,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS audit_logs (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id TEXT NOT NULL,
      timestamp TEXT NOT NULL,
      level INTEGER NOT NULL,
      operation TEXT NOT NULL,
      target_device TEXT NOT NULL,
      offset_lba INTEGER NOT NULL,
      length_bytes INTEGER NOT NULL,
      status TEXT NOT NULL,
      detail TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS recovery_exports (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id TEXT NOT NULL,
      file_entry_id INTEGER NOT NULL,
      file_name TEXT NOT NULL,
      destination_path TEXT NOT NULL,
      bytes_written INTEGER NOT NULL,
      sha256 TEXT NOT NULL,
      status TEXT NOT NULL,
      created_at TEXT NOT NULL,
      download_url TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS disk_images (
      session_id TEXT PRIMARY KEY,
      mode TEXT NOT NULL,
      source_device_id TEXT NOT NULL,
      image_path TEXT NOT NULL,
      image_file_name TEXT NOT NULL,
      map_file_name TEXT NOT NULL,
      total_sectors INTEGER NOT NULL,
      sector_size INTEGER NOT NULL,
      block_size_sectors INTEGER NOT NULL,
      recovered_sectors INTEGER NOT NULL,
      pending_sectors INTEGER NOT NULL,
      bad_sectors INTEGER NOT NULL,
      trim_zero_sectors INTEGER NOT NULL,
      passes_json TEXT NOT NULL,
      source_sha256 TEXT NOT NULL,
      image_sha256 TEXT NOT NULL,
      sha256_match INTEGER NOT NULL,
      duration_ms INTEGER NOT NULL,
      created_at TEXT NOT NULL,
      updated_at TEXT NOT NULL,
      image_download_url TEXT NOT NULL,
      map_download_url TEXT NOT NULL,
      runs_json TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS integrity_verifications (
      session_id TEXT PRIMARY KEY,
      hash_kind TEXT NOT NULL,
      source_sha256 TEXT NOT NULL,
      image_sha256 TEXT NOT NULL,
      source_bytes INTEGER NOT NULL,
      image_bytes INTEGER NOT NULL,
      intact INTEGER NOT NULL,
      sizes_match INTEGER NOT NULL,
      image_complete INTEGER NOT NULL,
      source_complete INTEGER NOT NULL,
      resumed INTEGER NOT NULL,
      verified_at TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS carved_files (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      session_id TEXT NOT NULL,
      signature_id TEXT NOT NULL,
      extension TEXT NOT NULL,
      file_name TEXT NOT NULL,
      start_lba INTEGER NOT NULL,
      byte_offset INTEGER NOT NULL,
      size_bytes INTEGER NOT NULL,
      has_valid_footer INTEGER NOT NULL,
      source_kind TEXT NOT NULL,
      confidence TEXT NOT NULL,
      sha256 TEXT NOT NULL,
      header_preview_hex TEXT NOT NULL,
      recovered_path TEXT NOT NULL,
      download_url TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE TABLE IF NOT EXISTS lab_referrals (
      session_id TEXT PRIMARY KEY,
      ticket_code TEXT NOT NULL,
      target_lab TEXT NOT NULL,
      operator_note TEXT NOT NULL,
      escalated_at TEXT NOT NULL,
      reason TEXT NOT NULL,
      FOREIGN KEY (session_id) REFERENCES sessions(id) ON DELETE CASCADE
    );

    CREATE INDEX IF NOT EXISTS idx_partitions_session ON partitions(session_id);
    CREATE INDEX IF NOT EXISTS idx_files_session ON file_entries(session_id, is_deleted);
    CREATE INDEX IF NOT EXISTS idx_audit_session ON audit_logs(session_id, id);
    CREATE INDEX IF NOT EXISTS idx_carved_session ON carved_files(session_id);
  `);

  const partCols = db.prepare('PRAGMA table_info(partitions)').all() as Array<{name: string}>;
  if (!partCols.some((c) => c.name === 'volume_geometry_json')) {
    db.exec('ALTER TABLE partitions ADD COLUMN volume_geometry_json TEXT');
  }

  const fileCols = db.prepare('PRAGMA table_info(file_entries)').all() as Array<{name: string}>;
  if (!fileCols.some((c) => c.name === 'category')) {
    db.exec('ALTER TABLE file_entries ADD COLUMN category TEXT');
  }
  if (!fileCols.some((c) => c.name === 'detected_signature_mismatch')) {
    db.exec('ALTER TABLE file_entries ADD COLUMN detected_signature_mismatch TEXT');
  }

  if (!customPath) {
    dbInstance = db;
  }
  return db;
}

export function createSessionRecord(
  db: Database.Database,
  session: SessionSummary,
  device: DiskDevice,
): void {
  const stmt = db.prepare(`
    INSERT INTO sessions (
      id, device_id, device_name, interface_type, capacity_bytes,
      created_at, status, recommended_route, current_level, device_snapshot_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    session.id,
    session.deviceId,
    session.deviceName,
    session.interfaceType,
    session.capacityBytes,
    session.createdAt,
    session.status,
    session.recommendedRoute,
    session.currentLevel,
    JSON.stringify(device),
  );
}

export function updateSessionStatus(
  db: Database.Database,
  sessionId: string,
  status: SessionSummary['status'],
  currentLevel: number,
  recommendedRoute?: SessionSummary['recommendedRoute'],
): void {
  if (recommendedRoute) {
    db.prepare(`
      UPDATE sessions SET status = ?, current_level = ?, recommended_route = ? WHERE id = ?
    `).run(status, currentLevel, recommendedRoute, sessionId);
  } else {
    db.prepare(`
      UPDATE sessions SET status = ?, current_level = ? WHERE id = ?
    `).run(status, currentLevel, sessionId);
  }
}

export function saveTriageReport(db: Database.Database, report: TriageReport): void {
  const stmt = db.prepare(`
    INSERT OR REPLACE INTO triage_reports (
      session_id, device_id, evaluated_at, overall_risk, recommended_route,
      recommendation_headline, recommendation_detail, allow_direct_logical,
      requires_explicit_ack, bitlocker_detected, trim_likely,
      mechanical_symptoms, stability_summary, report_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  stmt.run(
    report.sessionId,
    report.deviceId,
    report.evaluatedAt,
    report.overallRisk,
    report.recommendedRoute,
    report.recommendationHeadline,
    report.recommendationDetail,
    report.allowDirectLogicalAnalysis ? 1 : 0,
    report.requiresExplicitRiskAck ? 1 : 0,
    report.bitlockerDetected ? 1 : 0,
    report.trimLikely ? 1 : 0,
    report.mechanicalSymptoms ? 1 : 0,
    report.stabilitySummary,
    JSON.stringify(report),
  );
}

export function replaceSessionAnalysis(
  db: Database.Database,
  sessionId: string,
  partitions: PartitionInfo[],
  files: RecoveredFileEntry[],
): void {
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM partitions WHERE session_id = ?').run(sessionId);
    db.prepare('DELETE FROM file_entries WHERE session_id = ?').run(sessionId);

    const insertPart = db.prepare(`
      INSERT INTO partitions (
        session_id, partition_index, scheme, start_lba, sector_count,
        size_bytes, type_code, type_description, filesystem_type,
        volume_label, is_bootable, is_encrypted, parse_warnings_json, volume_geometry_json
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const p of partitions) {
      insertPart.run(
        sessionId,
        p.partitionIndex,
        p.scheme,
        p.startLba,
        p.sectorCount,
        p.sizeBytes,
        p.typeCode,
        p.typeDescription,
        p.filesystemType,
        p.volumeLabel,
        p.isBootable ? 1 : 0,
        p.isEncrypted ? 1 : 0,
        JSON.stringify(p.parseWarnings),
        p.volumeGeometry ? JSON.stringify(p.volumeGeometry) : null,
      );
    }

    const insertFile = db.prepare(`
      INSERT INTO file_entries (
        session_id, partition_index, filesystem_type, record_id, parent_record_id,
        name, full_path, is_directory, is_deleted, size_bytes,
        created_utc, modified_utc, recovery_confidence, confidence_reason,
        is_resident, data_runs_json, resident_base64, warnings_json,
        category, detected_signature_mismatch
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    for (const f of files) {
      insertFile.run(
        sessionId,
        f.partitionIndex,
        f.filesystemType,
        f.recordId,
        f.parentRecordId,
        f.name,
        f.fullPath,
        f.isDirectory ? 1 : 0,
        f.isDeleted ? 1 : 0,
        f.sizeBytes,
        f.createdUtc,
        f.modifiedUtc,
        f.recoveryConfidence,
        f.confidenceReason,
        f.isResident ? 1 : 0,
        JSON.stringify(f.dataRuns),
        f.residentBase64 ?? null,
        JSON.stringify(f.warnings),
        f.category ?? null,
        f.detectedSignatureMismatch ?? null,
      );
    }
  });

  tx();
}

export function appendAuditLogs(db: Database.Database, entries: AuditLogEntry[]): void {
  if (entries.length === 0) return;
  const stmt = db.prepare(`
    INSERT INTO audit_logs (
      session_id, timestamp, level, operation, target_device,
      offset_lba, length_bytes, status, detail
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const tx = db.transaction(() => {
    for (const e of entries) {
      stmt.run(
        e.sessionId,
        e.timestamp,
        e.level,
        e.operation,
        e.targetDevice,
        e.offsetLba,
        e.lengthBytes,
        e.status,
        e.detail,
      );
    }
  });
  tx();
}

export function insertRecoveryExport(
  db: Database.Database,
  record: RecoveryExportRecord,
): RecoveryExportRecord {
  const stmt = db.prepare(`
    INSERT INTO recovery_exports (
      session_id, file_entry_id, file_name, destination_path,
      bytes_written, sha256, status, created_at, download_url
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
  `);
  const info = stmt.run(
    record.sessionId,
    record.fileEntryId,
    record.fileName,
    record.destinationPath,
    record.bytesWritten,
    record.sha256,
    record.status,
    record.createdAt,
    record.downloadUrl,
  );
  return {...record, id: Number(info.lastInsertRowid)};
}

export function saveDiskImageRecord(db: Database.Database, img: DiskImageRecord): void {
  db.prepare(`
    INSERT OR REPLACE INTO disk_images (
      session_id, mode, source_device_id, image_path, image_file_name, map_file_name,
      total_sectors, sector_size, block_size_sectors, recovered_sectors, pending_sectors,
      bad_sectors, trim_zero_sectors, passes_json, source_sha256, image_sha256,
      sha256_match, duration_ms, created_at, updated_at, image_download_url, map_download_url, runs_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    img.sessionId,
    img.mode,
    img.sourceDeviceId,
    img.imagePath,
    img.imageFileName,
    img.mapFileName,
    img.totalSectors,
    img.sectorSize,
    img.blockSizeSectors,
    img.recoveredSectors,
    img.pendingSectors,
    img.badSectors,
    img.trimZeroSectors,
    JSON.stringify(img.passesCompleted),
    img.sourceSha256,
    img.imageSha256,
    img.sha256Match ? 1 : 0,
    img.durationMs,
    img.createdAt,
    img.updatedAt,
    img.imageDownloadUrl,
    img.mapDownloadUrl,
    JSON.stringify(img.runs),
  );
}

export function replaceCarvedFiles(
  db: Database.Database,
  sessionId: string,
  carved: CarvedFileEntry[],
): void {
  const tx = db.transaction(() => {
    db.prepare('DELETE FROM carved_files WHERE session_id = ?').run(sessionId);
    const stmt = db.prepare(`
      INSERT INTO carved_files (
        session_id, signature_id, extension, file_name, start_lba, byte_offset,
        size_bytes, has_valid_footer, source_kind, confidence, sha256,
        header_preview_hex, recovered_path, download_url
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);
    for (const c of carved) {
      stmt.run(
        sessionId,
        c.signatureId,
        c.extension,
        c.fileName,
        c.startLba,
        c.byteOffset,
        c.sizeBytes,
        c.hasValidFooter ? 1 : 0,
        c.sourceKind,
        c.confidence,
        c.sha256,
        c.headerPreviewHex,
        c.recoveredPath,
        c.downloadUrl,
      );
    }
  });
  tx();
}

export function saveLabReferral(db: Database.Database, ref: LabReferralRecord): void {
  db.prepare(`
    INSERT OR REPLACE INTO lab_referrals (
      session_id, ticket_code, target_lab, operator_note, escalated_at, reason
    ) VALUES (?, ?, ?, ?, ?, ?)
  `).run(ref.sessionId, ref.ticketCode, ref.targetLab, ref.operatorNote, ref.escalatedAt, ref.reason);
}

export function listSessions(db: Database.Database): SessionSummary[] {
  const rows = db
    .prepare(`
      SELECT
        s.id,
        s.device_id,
        s.device_name,
        s.interface_type,
        s.capacity_bytes,
        s.created_at,
        s.status,
        s.recommended_route,
        s.current_level,
        (SELECT COUNT(*) FROM partitions p WHERE p.session_id = s.id) AS partitions_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0) AS files_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0 AND f.is_deleted = 1) AS deleted_files_found,
        (SELECT ROUND(100.0 * (d.recovered_sectors + d.trim_zero_sectors) / MAX(1, d.total_sectors), 1) FROM disk_images d WHERE d.session_id = s.id) AS image_recovered_pct,
        (SELECT COUNT(*) FROM carved_files c WHERE c.session_id = s.id) AS carved_files_found
      FROM sessions s
      ORDER BY s.created_at DESC
    `)
    .all() as Array<Record<string, unknown>>;

  return rows.map((r) => ({
    id: String(r.id),
    deviceId: String(r.device_id),
    deviceName: String(r.device_name),
    interfaceType: r.interface_type as SessionSummary['interfaceType'],
    capacityBytes: Number(r.capacity_bytes),
    createdAt: String(r.created_at),
    status: r.status as SessionSummary['status'],
    recommendedRoute: r.recommended_route as SessionSummary['recommendedRoute'],
    currentLevel: Number(r.current_level),
    partitionsFound: Number(r.partitions_found),
    filesFound: Number(r.files_found),
    deletedFilesFound: Number(r.deleted_files_found),
    imageRecoveredPct: r.image_recovered_pct !== null ? Number(r.image_recovered_pct) : undefined,
    carvedFilesFound: Number(r.carved_files_found ?? 0),
  }));
}

export function getSessionDetail(db: Database.Database, sessionId: string): SessionDetail | null {
  const sessionRow = db
    .prepare(`
      SELECT
        s.*,
        (SELECT COUNT(*) FROM partitions p WHERE p.session_id = s.id) AS partitions_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0) AS files_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0 AND f.is_deleted = 1) AS deleted_files_found
      FROM sessions s
      WHERE s.id = ?
    `)
    .get(sessionId) as Record<string, unknown> | undefined;

  if (!sessionRow) return null;

  const triageRow = db
    .prepare('SELECT report_json FROM triage_reports WHERE session_id = ?')
    .get(sessionId) as {report_json: string} | undefined;

  const partitionRows = db
    .prepare('SELECT * FROM partitions WHERE session_id = ? ORDER BY partition_index ASC')
    .all(sessionId) as Array<Record<string, unknown>>;

  const fileRows = db
    .prepare('SELECT * FROM file_entries WHERE session_id = ? ORDER BY is_directory DESC, full_path ASC')
    .all(sessionId) as Array<Record<string, unknown>>;

  const auditRows = db
    .prepare('SELECT * FROM audit_logs WHERE session_id = ? ORDER BY id DESC LIMIT 500')
    .all(sessionId) as Array<Record<string, unknown>>;

  const exportRows = db
    .prepare('SELECT * FROM recovery_exports WHERE session_id = ? ORDER BY id DESC')
    .all(sessionId) as Array<Record<string, unknown>>;

  const imageRow = db
    .prepare('SELECT * FROM disk_images WHERE session_id = ?')
    .get(sessionId) as Record<string, unknown> | undefined;

  const carvedRows = db
    .prepare('SELECT * FROM carved_files WHERE session_id = ? ORDER BY id ASC')
    .all(sessionId) as Array<Record<string, unknown>>;

  const referralRow = db
    .prepare('SELECT * FROM lab_referrals WHERE session_id = ?')
    .get(sessionId) as Record<string, unknown> | undefined;

  const integrityRow = db
    .prepare('SELECT * FROM integrity_verifications WHERE session_id = ?')
    .get(sessionId) as Record<string, unknown> | undefined;

  let device: DiskDevice | null = null;
  try {
    device = JSON.parse(String(sessionRow.device_snapshot_json)) as DiskDevice;
  } catch {
    device = null;
  }

  return {
    session: {
      id: String(sessionRow.id),
      deviceId: String(sessionRow.device_id),
      deviceName: String(sessionRow.device_name),
      interfaceType: sessionRow.interface_type as SessionSummary['interfaceType'],
      capacityBytes: Number(sessionRow.capacity_bytes),
      createdAt: String(sessionRow.created_at),
      status: sessionRow.status as SessionSummary['status'],
      recommendedRoute: sessionRow.recommended_route as SessionSummary['recommendedRoute'],
      currentLevel: Number(sessionRow.current_level),
      partitionsFound: Number(sessionRow.partitions_found),
      filesFound: Number(sessionRow.files_found),
      deletedFilesFound: Number(sessionRow.deleted_files_found),
      carvedFilesFound: carvedRows.length,
      imageRecoveredPct: imageRow
        ? Number(
            (
              (100 * (Number(imageRow.recovered_sectors) + Number(imageRow.trim_zero_sectors))) /
              Math.max(1, Number(imageRow.total_sectors))
            ).toFixed(1),
          )
        : undefined,
    },
    device,
    triage: triageRow ? (JSON.parse(triageRow.report_json) as TriageReport) : null,
    partitions: partitionRows.map((p) => ({
      id: Number(p.id),
      partitionIndex: Number(p.partition_index),
      scheme: p.scheme as PartitionInfo['scheme'],
      startLba: Number(p.start_lba),
      sectorCount: Number(p.sector_count),
      sizeBytes: Number(p.size_bytes),
      typeCode: String(p.type_code),
      typeDescription: String(p.type_description),
      filesystemType: p.filesystem_type as PartitionInfo['filesystemType'],
      volumeLabel: String(p.volume_label),
      isBootable: Boolean(p.is_bootable),
      isEncrypted: Boolean(p.is_encrypted),
      parseWarnings: JSON.parse(String(p.parse_warnings_json)) as string[],
      volumeGeometry: p.volume_geometry_json
        ? (JSON.parse(String(p.volume_geometry_json)) as PartitionInfo['volumeGeometry'])
        : undefined,
    })),
    files: fileRows.map((f) => ({
      id: Number(f.id),
      partitionIndex: Number(f.partition_index),
      filesystemType: f.filesystem_type as RecoveredFileEntry['filesystemType'],
      recordId: String(f.record_id),
      parentRecordId: String(f.parent_record_id),
      name: String(f.name),
      fullPath: String(f.full_path),
      isDirectory: Boolean(f.is_directory),
      isDeleted: Boolean(f.is_deleted),
      sizeBytes: Number(f.size_bytes),
      createdUtc: f.created_utc ? String(f.created_utc) : null,
      modifiedUtc: f.modified_utc ? String(f.modified_utc) : null,
      recoveryConfidence: f.recovery_confidence as RecoveredFileEntry['recoveryConfidence'],
      confidenceReason: String(f.confidence_reason),
      isResident: Boolean(f.is_resident),
      dataRuns: JSON.parse(String(f.data_runs_json)) as RecoveredFileEntry['dataRuns'],
      residentBase64: f.resident_base64 ? String(f.resident_base64) : undefined,
      warnings: JSON.parse(String(f.warnings_json)) as string[],
      category: f.category ? (String(f.category) as RecoveredFileEntry['category']) : undefined,
      detectedSignatureMismatch: f.detected_signature_mismatch
        ? String(f.detected_signature_mismatch)
        : undefined,
    })),
    auditLogs: auditRows.map((a) => ({
      id: Number(a.id),
      sessionId: String(a.session_id),
      timestamp: String(a.timestamp),
      level: Number(a.level),
      operation: String(a.operation),
      targetDevice: String(a.target_device),
      offsetLba: Number(a.offset_lba),
      lengthBytes: Number(a.length_bytes),
      status: a.status as AuditLogEntry['status'],
      detail: String(a.detail),
    })),
    exports: exportRows.map((ex) => ({
      id: Number(ex.id),
      sessionId: String(ex.session_id),
      fileEntryId: Number(ex.file_entry_id),
      fileName: String(ex.file_name),
      destinationPath: String(ex.destination_path),
      bytesWritten: Number(ex.bytes_written),
      sha256: String(ex.sha256),
      status: ex.status as RecoveryExportRecord['status'],
      createdAt: String(ex.created_at),
      downloadUrl: String(ex.download_url),
    })),
    diskImage: imageRow
      ? {
          sessionId: String(imageRow.session_id),
          mode: imageRow.mode as DiskImageRecord['mode'],
          sourceDeviceId: String(imageRow.source_device_id),
          imagePath: String(imageRow.image_path),
          imageFileName: String(imageRow.image_file_name),
          mapFileName: String(imageRow.map_file_name),
          totalSectors: Number(imageRow.total_sectors),
          sectorSize: Number(imageRow.sector_size),
          blockSizeSectors: Number(imageRow.block_size_sectors),
          recoveredSectors: Number(imageRow.recovered_sectors),
          pendingSectors: Number(imageRow.pending_sectors),
          badSectors: Number(imageRow.bad_sectors),
          trimZeroSectors: Number(imageRow.trim_zero_sectors),
          passesCompleted: JSON.parse(String(imageRow.passes_json)) as string[],
          sourceSha256: String(imageRow.source_sha256),
          imageSha256: String(imageRow.image_sha256),
          sha256Match: Boolean(imageRow.sha256_match),
          durationMs: Number(imageRow.duration_ms),
          createdAt: String(imageRow.created_at),
          updatedAt: String(imageRow.updated_at),
          imageDownloadUrl: String(imageRow.image_download_url),
          mapDownloadUrl: String(imageRow.map_download_url),
          runs: JSON.parse(String(imageRow.runs_json)) as DiskImageRecord['runs'],
        }
      : null,
    integrityVerification: integrityRow
      ? ({
          sessionId: String(integrityRow.session_id),
          hashKind: String(integrityRow.hash_kind),
          sourceSha256: String(integrityRow.source_sha256),
          imageSha256: String(integrityRow.image_sha256),
          sourceBytes: Number(integrityRow.source_bytes),
          imageBytes: Number(integrityRow.image_bytes),
          intact: Boolean(integrityRow.intact),
          sizesMatch: Boolean(integrityRow.sizes_match),
          imageComplete: Boolean(integrityRow.image_complete),
          sourceComplete: Boolean(integrityRow.source_complete),
          resumed: Boolean(integrityRow.resumed),
          verifiedAt: String(integrityRow.verified_at),
        } satisfies IntegrityVerification)
      : null,
    carvedFiles: carvedRows.map((c) => ({
      id: Number(c.id),
      sessionId: String(c.session_id),
      signatureId: c.signature_id as CarvedFileEntry['signatureId'],
      extension: String(c.extension),
      fileName: String(c.file_name),
      startLba: Number(c.start_lba),
      byteOffset: Number(c.byte_offset),
      sizeBytes: Number(c.size_bytes),
      hasValidFooter: Boolean(c.has_valid_footer),
      sourceKind: c.source_kind as CarvedFileEntry['sourceKind'],
      confidence: c.confidence as CarvedFileEntry['confidence'],
      sha256: String(c.sha256),
      headerPreviewHex: String(c.header_preview_hex),
      recoveredPath: String(c.recovered_path),
      downloadUrl: String(c.download_url),
    })),
    labReferral: referralRow
      ? {
          sessionId: String(referralRow.session_id),
          ticketCode: String(referralRow.ticket_code),
          targetLab: String(referralRow.target_lab),
          operatorNote: String(referralRow.operator_note),
          escalatedAt: String(referralRow.escalated_at),
          reason: String(referralRow.reason),
        }
      : null,
  };
}

export function getFileEntryById(
  db: Database.Database,
  sessionId: string,
  fileEntryId: number,
): RecoveredFileEntry | null {
  const f = db
    .prepare('SELECT * FROM file_entries WHERE session_id = ? AND id = ?')
    .get(sessionId, fileEntryId) as Record<string, unknown> | undefined;

  if (!f) return null;

  return {
    id: Number(f.id),
    partitionIndex: Number(f.partition_index),
    filesystemType: f.filesystem_type as RecoveredFileEntry['filesystemType'],
    recordId: String(f.record_id),
    parentRecordId: String(f.parent_record_id),
    name: String(f.name),
    fullPath: String(f.full_path),
    isDirectory: Boolean(f.is_directory),
    isDeleted: Boolean(f.is_deleted),
    sizeBytes: Number(f.size_bytes),
    createdUtc: f.created_utc ? String(f.created_utc) : null,
    modifiedUtc: f.modified_utc ? String(f.modified_utc) : null,
    recoveryConfidence: f.recovery_confidence as RecoveredFileEntry['recoveryConfidence'],
    confidenceReason: String(f.confidence_reason),
    isResident: Boolean(f.is_resident),
    dataRuns: JSON.parse(String(f.data_runs_json)) as RecoveredFileEntry['dataRuns'],
    residentBase64: f.resident_base64 ? String(f.resident_base64) : undefined,
    warnings: JSON.parse(String(f.warnings_json)) as string[],
    category: f.category ? (String(f.category) as RecoveredFileEntry['category']) : undefined,
    detectedSignatureMismatch: f.detected_signature_mismatch
      ? String(f.detected_signature_mismatch)
      : undefined,
  };
}

export function deleteSessionRecord(db: Database.Database, sessionId: string): boolean {
  const info = db.prepare('DELETE FROM sessions WHERE id = ?').run(sessionId);
  return info.changes > 0;
}

