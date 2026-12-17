//! Puerto 1:1 de server/db.ts — persistencia SQLite (rusqlite bundled).

use rusqlite::{params, Connection, OptionalExtension, Row};

use crate::contract::*;
use crate::error::{EngineError, EngineResult};
use crate::util::{db_path, utc_now_iso};

// ---------- helpers enum <-> TEXT ----------

fn enum_to_str<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|x| x.as_str().map(|s| s.to_string()))
        .unwrap_or_default()
}

fn str_to_enum<T: serde::de::DeserializeOwned>(s: &str, ctx: &str) -> EngineResult<T> {
    serde_json::from_value(serde_json::Value::String(s.to_string())).map_err(|e| {
        EngineError::internal(format!(
            "Valor de enumeración inválido en {ctx}: '{s}' ({e})"
        ))
    })
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Igual que los `row.x ? String(row.x) : null` del TS: una cadena vacía se
/// trata como ausente.
fn non_empty(v: Option<String>) -> Option<String> {
    v.filter(|s| !s.is_empty())
}

// ---------- getDb ----------

pub fn get_db(custom_path: Option<&str>) -> EngineResult<Connection> {
    let target = match custom_path {
        Some(p) => {
            if p == ":memory:" {
                None
            } else {
                let path = std::path::PathBuf::from(p);
                // Igual que el TS: crea el directorio padre de cualquier ruta
                // personalizada (no sólo la de por defecto).
                if let Some(parent) = path.parent() {
                    if !parent.as_os_str().is_empty() {
                        std::fs::create_dir_all(parent)?;
                    }
                }
                Some(path)
            }
        }
        None => {
            let p = db_path();
            let _ = std::fs::create_dir_all(p.parent().unwrap_or(std::path::Path::new(".")));
            Some(p)
        }
    };

    let conn = match &target {
        Some(path) => Connection::open(path)?,
        None => Connection::open_in_memory()?,
    };
    // better-sqlite3 usa un timeout de 5 s por defecto: esperamos en vez de
    // fallar inmediatamente con SQLITE_BUSY bajo escrituras concurrentes.
    conn.busy_timeout(std::time::Duration::from_millis(5_000))?;
    conn.pragma_update(None, "journal_mode", "WAL").ok();
    // ON DELETE CASCADE depende de esto: no lo silenciamos.
    conn.pragma_update(None, "foreign_keys", "ON")?;

    conn.execute_batch(
        r#"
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
    "#,
    )?;

    // Migraciones (paridad con el TS: PRAGMA table_info + ALTER TABLE).
    let part_has_geometry: bool = conn
        .prepare("PRAGMA table_info(partitions)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(|n| n.ok())
        .any(|n| n == "volume_geometry_json");
    if !part_has_geometry {
        conn.execute_batch("ALTER TABLE partitions ADD COLUMN volume_geometry_json TEXT")?;
    }

    let file_cols: Vec<String> = conn
        .prepare("PRAGMA table_info(file_entries)")?
        .query_map([], |r| r.get::<_, String>(1))?
        .filter_map(|n| n.ok())
        .collect();
    if !file_cols.iter().any(|n| n == "category") {
        conn.execute_batch("ALTER TABLE file_entries ADD COLUMN category TEXT")?;
    }
    if !file_cols.iter().any(|n| n == "detected_signature_mismatch") {
        conn.execute_batch("ALTER TABLE file_entries ADD COLUMN detected_signature_mismatch TEXT")?;
    }

    Ok(conn)
}

// ---------- escrituras ----------

pub fn create_session_record(
    db: &Connection,
    session: &SessionSummary,
    device: &DiskDevice,
) -> EngineResult<()> {
    db.execute(
        r#"INSERT INTO sessions (
      id, device_id, device_name, interface_type, capacity_bytes,
      created_at, status, recommended_route, current_level, device_snapshot_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)"#,
        params![
            session.id,
            session.device_id,
            session.device_name,
            enum_to_str(&session.interface_type),
            to_i64(session.capacity_bytes),
            session.created_at,
            enum_to_str(&session.status),
            enum_to_str(&session.recommended_route),
            session.current_level,
            serde_json::to_string(device)?,
        ],
    )?;
    Ok(())
}

pub fn update_session_status(
    db: &Connection,
    session_id: &str,
    status: &SessionStatus,
    current_level: i64,
    recommended_route: Option<RecommendedRoute>,
) -> EngineResult<()> {
    match recommended_route {
        Some(route) => {
            db.execute(
                "UPDATE sessions SET status = ?1, current_level = ?2, recommended_route = ?3 WHERE id = ?4",
                params![enum_to_str(status), current_level, enum_to_str(&route), session_id],
            )?;
        }
        None => {
            db.execute(
                "UPDATE sessions SET status = ?1, current_level = ?2 WHERE id = ?3",
                params![enum_to_str(status), current_level, session_id],
            )?;
        }
    }
    Ok(())
}

/// Reconciliación de arranque: un imaging que quedó `IMAGEN_EN_PROGRESO` no
/// puede seguir vivo porque el proceso que lo ejecutaba ya no existe. Se marca
/// `CANCELADO` para que la UI no muestre un progreso obsoleto y el usuario sepa
/// que puede reanudar con el mapa. Debe llamarse una sola vez, antes de aceptar
/// peticiones, para no confundir una operación realmente activa.
pub fn reconcile_stale_imaging(db: &Connection) -> EngineResult<usize> {
    let updated = db.execute(
        "UPDATE sessions SET status = ?1 WHERE status = ?2",
        params![
            enum_to_str(&SessionStatus::CANCELADO),
            enum_to_str(&SessionStatus::IMAGEN_EN_PROGRESO)
        ],
    )?;
    Ok(updated)
}

pub fn save_triage_report(db: &Connection, report: &TriageReport) -> EngineResult<()> {
    db.execute(
        r#"INSERT OR REPLACE INTO triage_reports (
      session_id, device_id, evaluated_at, overall_risk, recommended_route,
      recommendation_headline, recommendation_detail, allow_direct_logical,
      requires_explicit_ack, bitlocker_detected, trim_likely,
      mechanical_symptoms, stability_summary, report_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)"#,
        params![
            report.session_id,
            report.device_id,
            report.evaluated_at,
            enum_to_str(&report.overall_risk),
            enum_to_str(&report.recommended_route),
            report.recommendation_headline,
            report.recommendation_detail,
            report.allow_direct_logical_analysis as i64,
            report.requires_explicit_risk_ack as i64,
            report.bitlocker_detected as i64,
            report.trim_likely as i64,
            report.mechanical_symptoms as i64,
            report.stability_summary,
            serde_json::to_string(report)?,
        ],
    )?;
    Ok(())
}

pub fn replace_session_analysis(
    db: &Connection,
    session_id: &str,
    partitions: &[PartitionInfo],
    files: &[RecoveredFileEntry],
) -> EngineResult<()> {
    let tx = db.unchecked_transaction()?;

    tx.execute(
        "DELETE FROM partitions WHERE session_id = ?1",
        params![session_id],
    )?;
    tx.execute(
        "DELETE FROM file_entries WHERE session_id = ?1",
        params![session_id],
    )?;
    {
        let mut insert_part = tx.prepare_cached(
            r#"INSERT INTO partitions (
        session_id, partition_index, scheme, start_lba, sector_count,
        size_bytes, type_code, type_description, filesystem_type,
        volume_label, is_bootable, is_encrypted, parse_warnings_json, volume_geometry_json
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)"#,
        )?;

        for p in partitions {
            insert_part.execute(params![
                session_id,
                p.partition_index,
                enum_to_str(&p.scheme),
                to_i64(p.start_lba),
                to_i64(p.sector_count),
                to_i64(p.size_bytes),
                p.type_code,
                p.type_description,
                enum_to_str(&p.filesystem_type),
                p.volume_label,
                p.is_bootable as i64,
                p.is_encrypted as i64,
                serde_json::to_string(&p.parse_warnings)?,
                p.volume_geometry
                    .as_ref()
                    .map(|g| serde_json::to_string(g).unwrap_or_default()),
            ])?;
        }
    }

    {
        let mut insert_file = tx.prepare_cached(
            r#"INSERT INTO file_entries (
        session_id, partition_index, filesystem_type, record_id, parent_record_id,
        name, full_path, is_directory, is_deleted, size_bytes,
        created_utc, modified_utc, recovery_confidence, confidence_reason,
        is_resident, data_runs_json, resident_base64, warnings_json,
        category, detected_signature_mismatch
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20)"#,
        )?;

        for f in files {
            insert_file.execute(params![
                session_id,
                f.partition_index,
                enum_to_str(&f.filesystem_type),
                f.record_id,
                f.parent_record_id,
                f.name,
                f.full_path,
                f.is_directory as i64,
                f.is_deleted as i64,
                to_i64(f.size_bytes),
                f.created_utc,
                f.modified_utc,
                enum_to_str(&f.recovery_confidence),
                f.confidence_reason,
                f.is_resident as i64,
                serde_json::to_string(&f.data_runs)?,
                f.resident_base64,
                serde_json::to_string(&f.warnings)?,
                f.category.as_ref().map(enum_to_str),
                f.detected_signature_mismatch,
            ])?;
        }
    }

    tx.commit()?;
    Ok(())
}

pub fn append_audit_logs(db: &Connection, entries: Vec<AuditLogEntry>) -> EngineResult<()> {
    if entries.is_empty() {
        return Ok(());
    }
    let tx = db.unchecked_transaction()?;
    {
        let mut stmt = tx.prepare_cached(
            r#"INSERT INTO audit_logs (
        session_id, timestamp, level, operation, target_device,
        offset_lba, length_bytes, status, detail
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"#,
        )?;
        for e in &entries {
            stmt.execute(params![
                e.session_id,
                e.timestamp,
                e.level,
                e.operation,
                e.target_device,
                to_i64(e.offset_lba),
                to_i64(e.length_bytes),
                enum_to_str(&e.status),
                e.detail,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn insert_recovery_export(
    db: &Connection,
    record: &RecoveryExportRecord,
) -> EngineResult<RecoveryExportRecord> {
    db.execute(
        r#"INSERT INTO recovery_exports (
      session_id, file_entry_id, file_name, destination_path,
      bytes_written, sha256, status, created_at, download_url
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)"#,
        params![
            record.session_id,
            record.file_entry_id,
            record.file_name,
            record.destination_path,
            to_i64(record.bytes_written),
            record.sha256,
            enum_to_str(&record.status),
            record.created_at,
            record.download_url,
        ],
    )?;
    let mut out = record.clone();
    out.id = Some(db.last_insert_rowid());
    Ok(out)
}

pub fn save_disk_image_record(db: &Connection, img: &DiskImageRecord) -> EngineResult<()> {
    db.execute(
        r#"INSERT OR REPLACE INTO disk_images (
      session_id, mode, source_device_id, image_path, image_file_name, map_file_name,
      total_sectors, sector_size, block_size_sectors, recovered_sectors, pending_sectors,
      bad_sectors, trim_zero_sectors, passes_json, source_sha256, image_sha256,
      sha256_match, duration_ms, created_at, updated_at, image_download_url, map_download_url, runs_json
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)"#,
        params![
            img.session_id,
            enum_to_str(&img.mode),
            img.source_device_id,
            img.image_path,
            img.image_file_name,
            img.map_file_name,
            to_i64(img.total_sectors),
            to_i64(img.sector_size),
            to_i64(img.block_size_sectors),
            to_i64(img.recovered_sectors),
            to_i64(img.pending_sectors),
            to_i64(img.bad_sectors),
            to_i64(img.trim_zero_sectors),
            serde_json::to_string(&img.passes_completed)?,
            img.source_sha256,
            img.image_sha256,
            img.sha256_match as i64,
            to_i64(img.duration_ms),
            img.created_at,
            img.updated_at,
            img.image_download_url,
            img.map_download_url,
            serde_json::to_string(&img.runs)?,
        ],
    )?;
    Ok(())
}

/// Guarda (o reemplaza) la última verificación completa de la sesión.
pub fn save_integrity_verification(db: &Connection, v: &IntegrityVerification) -> EngineResult<()> {
    db.execute(
        r#"INSERT OR REPLACE INTO integrity_verifications (
      session_id, hash_kind, source_sha256, image_sha256, source_bytes, image_bytes,
      intact, sizes_match, image_complete, source_complete, resumed, verified_at
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)"#,
        params![
            v.session_id,
            v.hash_kind,
            v.source_sha256,
            v.image_sha256,
            to_i64(v.source_bytes),
            to_i64(v.image_bytes),
            v.intact as i64,
            v.sizes_match as i64,
            v.image_complete as i64,
            v.source_complete as i64,
            v.resumed as i64,
            v.verified_at,
        ],
    )?;
    Ok(())
}

pub fn replace_carved_files(
    db: &Connection,
    session_id: &str,
    carved: &[CarvedFileEntry],
) -> EngineResult<()> {
    let tx = db.unchecked_transaction()?;
    tx.execute(
        "DELETE FROM carved_files WHERE session_id = ?1",
        params![session_id],
    )?;
    {
        let mut stmt = tx.prepare_cached(
            r#"INSERT INTO carved_files (
        session_id, signature_id, extension, file_name, start_lba, byte_offset,
        size_bytes, has_valid_footer, source_kind, confidence, sha256,
        header_preview_hex, recovered_path, download_url
      ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)"#,
        )?;
        for c in carved {
            stmt.execute(params![
                session_id,
                enum_to_str(&c.signature_id),
                c.extension,
                c.file_name,
                to_i64(c.start_lba),
                to_i64(c.byte_offset),
                to_i64(c.size_bytes),
                c.has_valid_footer as i64,
                enum_to_str(&c.source_kind),
                enum_to_str(&c.confidence),
                c.sha256,
                c.header_preview_hex,
                c.recovered_path,
                c.download_url,
            ])?;
        }
    }
    tx.commit()?;
    Ok(())
}

pub fn save_lab_referral(db: &Connection, r: &LabReferralRecord) -> EngineResult<()> {
    db.execute(
        r#"INSERT OR REPLACE INTO lab_referrals (
      session_id, ticket_code, target_lab, operator_note, escalated_at, reason
    ) VALUES (?1, ?2, ?3, ?4, ?5, ?6)"#,
        params![
            r.session_id,
            r.ticket_code,
            r.target_lab,
            r.operator_note,
            r.escalated_at,
            r.reason
        ],
    )?;
    Ok(())
}

// ---------- lecturas ----------

pub fn list_sessions(db: &Connection) -> EngineResult<Vec<SessionSummary>> {
    let mut stmt = db.prepare(
        r#"SELECT
        s.id, s.device_id, s.device_name, s.interface_type, s.capacity_bytes,
        s.created_at, s.status, s.recommended_route, s.current_level,
        (SELECT COUNT(*) FROM partitions p WHERE p.session_id = s.id) AS partitions_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0) AS files_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0 AND f.is_deleted = 1) AS deleted_files_found,
        (SELECT ROUND(100.0 * (d.recovered_sectors + d.trim_zero_sectors) / MAX(1, d.total_sectors), 1) FROM disk_images d WHERE d.session_id = s.id) AS image_recovered_pct,
        (SELECT COUNT(*) FROM carved_files c WHERE c.session_id = s.id) AS carved_files_found
      FROM sessions s
      ORDER BY s.created_at DESC"#,
    )?;
    let rows = stmt.query_map([], |r| {
        Ok((
            r.get::<_, String>("id")?,
            r.get::<_, String>("device_id")?,
            r.get::<_, String>("device_name")?,
            r.get::<_, String>("interface_type")?,
            r.get::<_, i64>("capacity_bytes")?,
            r.get::<_, String>("created_at")?,
            r.get::<_, String>("status")?,
            r.get::<_, String>("recommended_route")?,
            r.get::<_, i64>("current_level")?,
            r.get::<_, i64>("partitions_found")?,
            r.get::<_, i64>("files_found")?,
            r.get::<_, i64>("deleted_files_found")?,
            r.get::<_, Option<f64>>("image_recovered_pct")?,
            r.get::<_, i64>("carved_files_found")?,
        ))
    })?;

    let mut out = Vec::new();
    for row in rows {
        let (
            id,
            device_id,
            device_name,
            interface_type,
            capacity_bytes,
            created_at,
            status,
            recommended_route,
            current_level,
            partitions_found,
            files_found,
            deleted_files_found,
            image_recovered_pct,
            carved_files_found,
        ) = row?;
        out.push(SessionSummary {
            id,
            device_id,
            device_name,
            interface_type: str_to_enum(&interface_type, "sessions.interface_type")?,
            capacity_bytes: capacity_bytes.max(0) as u64,
            created_at,
            status: str_to_enum(&status, "sessions.status")?,
            recommended_route: str_to_enum(&recommended_route, "sessions.recommended_route")?,
            current_level,
            partitions_found,
            files_found,
            deleted_files_found,
            image_recovered_pct,
            carved_files_found: Some(carved_files_found),
        });
    }
    Ok(out)
}

fn row_to_partition(r: &Row<'_>) -> Result<PartitionInfo, rusqlite::Error> {
    let warnings_json: String = r.get("parse_warnings_json")?;
    let geometry_json: Option<String> = r.get("volume_geometry_json").ok();
    Ok(PartitionInfo {
        id: Some(r.get::<_, i64>("id")?),
        partition_index: r.get("partition_index")?,
        scheme: r
            .get::<_, String>("scheme")
            .and_then(|s| {
                str_to_enum(&s, "partitions.scheme").map_err(|_| rusqlite::Error::InvalidQuery)
            })
            .unwrap_or(PartitionScheme::MBR),
        start_lba: r.get::<_, i64>("start_lba").map(|v| v.max(0) as u64)?,
        sector_count: r.get::<_, i64>("sector_count").map(|v| v.max(0) as u64)?,
        size_bytes: r.get::<_, i64>("size_bytes").map(|v| v.max(0) as u64)?,
        type_code: r.get::<_, String>("type_code")?,
        type_description: r.get::<_, String>("type_description")?,
        filesystem_type: r
            .get::<_, String>("filesystem_type")
            .and_then(|s| {
                str_to_enum(&s, "partitions.filesystem_type")
                    .map_err(|_| rusqlite::Error::InvalidQuery)
            })
            .unwrap_or(FilesystemType::Unknown),
        volume_label: r.get::<_, String>("volume_label")?,
        is_bootable: r.get::<_, i64>("is_bootable")? != 0,
        is_encrypted: r.get::<_, i64>("is_encrypted")? != 0,
        parse_warnings: serde_json::from_str(&warnings_json).unwrap_or_default(),
        volume_geometry: geometry_json.and_then(|g| serde_json::from_str(&g).ok()),
    })
}

fn row_to_file(f: &Row<'_>) -> Result<RecoveredFileEntry, rusqlite::Error> {
    Ok(RecoveredFileEntry {
        id: Some(f.get::<_, i64>("id")?),
        partition_index: f.get("partition_index")?,
        filesystem_type: f
            .get::<_, String>("filesystem_type")
            .and_then(|s| {
                str_to_enum(&s, "file_entries.filesystem_type")
                    .map_err(|_| rusqlite::Error::InvalidQuery)
            })
            .unwrap_or(FilesystemType::Unknown),
        record_id: f.get::<_, String>("record_id")?,
        parent_record_id: f.get::<_, String>("parent_record_id")?,
        name: f.get::<_, String>("name")?,
        full_path: f.get::<_, String>("full_path")?,
        is_directory: f.get::<_, i64>("is_directory")? != 0,
        is_deleted: f.get::<_, i64>("is_deleted")? != 0,
        size_bytes: f.get::<_, i64>("size_bytes").map(|v| v.max(0) as u64)?,
        created_utc: non_empty(f.get("created_utc")?),
        modified_utc: non_empty(f.get("modified_utc")?),
        recovery_confidence: f
            .get::<_, String>("recovery_confidence")
            .and_then(|s| {
                str_to_enum(&s, "file_entries.recovery_confidence")
                    .map_err(|_| rusqlite::Error::InvalidQuery)
            })
            .unwrap_or(RecoveryConfidence::NULA),
        confidence_reason: f.get::<_, String>("confidence_reason")?,
        is_resident: f.get::<_, i64>("is_resident")? != 0,
        data_runs: f
            .get::<_, String>("data_runs_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        resident_base64: non_empty(f.get("resident_base64")?),
        warnings: f
            .get::<_, String>("warnings_json")
            .ok()
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default(),
        category: f
            .get::<_, Option<String>>("category")?
            .and_then(|s| str_to_enum(&s, "file_entries.category").ok()),
        detected_signature_mismatch: non_empty(f.get("detected_signature_mismatch")?),
    })
}

pub fn get_session_detail(
    db: &Connection,
    session_id: &str,
) -> EngineResult<Option<SessionDetail>> {
    let session_row = db
        .query_row(
            r#"SELECT
        s.*,
        (SELECT COUNT(*) FROM partitions p WHERE p.session_id = s.id) AS partitions_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0) AS files_found,
        (SELECT COUNT(*) FROM file_entries f WHERE f.session_id = s.id AND f.is_directory = 0 AND f.is_deleted = 1) AS deleted_files_found
      FROM sessions s WHERE s.id = ?1"#,
            params![session_id],
            |r| {
                Ok((
                    r.get::<_, String>("id")?,
                    r.get::<_, String>("device_id")?,
                    r.get::<_, String>("device_name")?,
                    r.get::<_, String>("interface_type")?,
                    r.get::<_, i64>("capacity_bytes")?,
                    r.get::<_, String>("created_at")?,
                    r.get::<_, String>("status")?,
                    r.get::<_, String>("recommended_route")?,
                    r.get::<_, i64>("current_level")?,
                    r.get::<_, String>("device_snapshot_json")?,
                    r.get::<_, i64>("partitions_found")?,
                    r.get::<_, i64>("files_found")?,
                    r.get::<_, i64>("deleted_files_found")?,
                ))
            },
        )
        .optional()?;

    let Some((
        id,
        device_id,
        device_name,
        interface_type,
        capacity_bytes,
        created_at,
        status,
        recommended_route,
        current_level,
        device_snapshot_json,
        partitions_found,
        files_found,
        deleted_files_found,
    )) = session_row
    else {
        return Ok(None);
    };

    let triage_report: Option<TriageReport> = db
        .query_row(
            "SELECT report_json FROM triage_reports WHERE session_id = ?1",
            params![session_id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .and_then(|s| serde_json::from_str(&s).ok());

    let mut partitions = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT * FROM partitions WHERE session_id = ?1 ORDER BY partition_index ASC",
        )?;
        let rows = stmt.query_map(params![session_id], row_to_partition)?;
        for row in rows {
            partitions.push(row?);
        }
    }

    let mut files = Vec::new();
    {
        let mut stmt = db.prepare(
            "SELECT * FROM file_entries WHERE session_id = ?1 ORDER BY is_directory DESC, full_path ASC",
        )?;
        let rows = stmt.query_map(params![session_id], row_to_file)?;
        for row in rows {
            files.push(row?);
        }
    }

    let audit_logs = {
        let mut stmt = db
            .prepare("SELECT * FROM audit_logs WHERE session_id = ?1 ORDER BY id DESC LIMIT 500")?;
        let rows = stmt.query_map(params![session_id], |a| {
            Ok(AuditLogEntry {
                id: Some(a.get::<_, i64>("id")?),
                session_id: a.get::<_, String>("session_id")?,
                timestamp: a.get::<_, String>("timestamp")?,
                level: a.get::<_, i64>("level")?,
                operation: a.get::<_, String>("operation")?,
                target_device: a.get::<_, String>("target_device")?,
                offset_lba: a.get::<_, i64>("offset_lba").map(|v| v.max(0) as u64)?,
                length_bytes: a.get::<_, i64>("length_bytes").map(|v| v.max(0) as u64)?,
                status: a
                    .get::<_, String>("status")
                    .and_then(|s| {
                        str_to_enum(&s, "audit_logs.status")
                            .map_err(|_| rusqlite::Error::InvalidQuery)
                    })
                    .unwrap_or(AuditStatus::Ok),
                detail: a.get::<_, String>("detail")?,
            })
        })?;
        let mut v = Vec::new();
        for row in rows {
            v.push(row?);
        }
        v
    };

    let exports = {
        let mut stmt =
            db.prepare("SELECT * FROM recovery_exports WHERE session_id = ?1 ORDER BY id DESC")?;
        let rows = stmt.query_map(params![session_id], |ex| {
            Ok(RecoveryExportRecord {
                id: Some(ex.get::<_, i64>("id")?),
                session_id: ex.get::<_, String>("session_id")?,
                file_entry_id: ex.get::<_, i64>("file_entry_id")?,
                file_name: ex.get::<_, String>("file_name")?,
                destination_path: ex.get::<_, String>("destination_path")?,
                bytes_written: ex.get::<_, i64>("bytes_written").map(|v| v.max(0) as u64)?,
                sha256: ex.get::<_, String>("sha256")?,
                status: ex
                    .get::<_, String>("status")
                    .and_then(|s| {
                        str_to_enum(&s, "recovery_exports.status")
                            .map_err(|_| rusqlite::Error::InvalidQuery)
                    })
                    .unwrap_or(ExportStatus::Completado),
                created_at: ex.get::<_, String>("created_at")?,
                download_url: ex.get::<_, String>("download_url")?,
            })
        })?;
        let mut v = Vec::new();
        for row in rows {
            v.push(row?);
        }
        v
    };

    let image_row = db
        .query_row(
            "SELECT * FROM disk_images WHERE session_id = ?1",
            params![session_id],
            |i| {
                Ok((
                    i.get::<_, String>("mode").unwrap_or_default(),
                    i.get::<_, String>("source_device_id")?,
                    i.get::<_, String>("image_path")?,
                    i.get::<_, String>("image_file_name")?,
                    i.get::<_, String>("map_file_name")?,
                    i.get::<_, i64>("total_sectors")?,
                    i.get::<_, i64>("sector_size")?,
                    i.get::<_, i64>("block_size_sectors")?,
                    i.get::<_, i64>("recovered_sectors")?,
                    i.get::<_, i64>("pending_sectors")?,
                    i.get::<_, i64>("bad_sectors")?,
                    i.get::<_, i64>("trim_zero_sectors")?,
                    i.get::<_, String>("passes_json")?,
                    i.get::<_, String>("source_sha256")?,
                    i.get::<_, String>("image_sha256")?,
                    i.get::<_, i64>("sha256_match")?,
                    i.get::<_, i64>("duration_ms")?,
                    i.get::<_, String>("created_at")?,
                    i.get::<_, String>("updated_at")?,
                    i.get::<_, String>("image_download_url")?,
                    i.get::<_, String>("map_download_url")?,
                    i.get::<_, String>("runs_json")?,
                ))
            },
        )
        .optional()?;

    let disk_image: Option<DiskImageRecord> = image_row.map(
        |(
            mode,
            source_device_id,
            image_path,
            image_file_name,
            map_file_name,
            total_sectors,
            sector_size,
            block_size_sectors,
            recovered_sectors,
            pending_sectors,
            bad_sectors,
            trim_zero_sectors,
            passes_json,
            source_sha256,
            image_sha256,
            sha256_match,
            duration_ms,
            created_at,
            updated_at,
            image_download_url,
            map_download_url,
            runs_json,
        )| {
            DiskImageRecord {
                session_id: id.clone(),
                mode: str_to_enum(&mode, "disk_images.mode").unwrap_or(ImageMode::Level2Fast),
                source_device_id,
                // La huella vive en el mapa de reanudación; la BD es solo
                // caché para la UI y no participa en la validación del origen.
                source_fingerprint: None,
                image_path,
                image_file_name,
                map_file_name,
                total_sectors: total_sectors.max(0) as u64,
                sector_size: sector_size.max(0) as u64,
                block_size_sectors: block_size_sectors.max(0) as u64,
                recovered_sectors: recovered_sectors.max(0) as u64,
                pending_sectors: pending_sectors.max(0) as u64,
                bad_sectors: bad_sectors.max(0) as u64,
                trim_zero_sectors: trim_zero_sectors.max(0) as u64,
                passes_completed: serde_json::from_str(&passes_json).unwrap_or_default(),
                source_sha256,
                image_sha256,
                sha256_match: sha256_match != 0,
                duration_ms: duration_ms.max(0) as u64,
                created_at,
                updated_at,
                image_download_url,
                map_download_url,
                runs: serde_json::from_str(&runs_json).unwrap_or_default(),
            }
        },
    );

    let mut carved_files = Vec::new();
    {
        let mut stmt =
            db.prepare("SELECT * FROM carved_files WHERE session_id = ?1 ORDER BY id ASC")?;
        let rows = stmt.query_map(params![session_id], |c| {
            Ok(CarvedFileEntry {
                id: Some(c.get::<_, i64>("id")?),
                session_id: c.get::<_, String>("session_id")?,
                signature_id: c
                    .get::<_, String>("signature_id")
                    .and_then(|s| {
                        str_to_enum(&s, "carved_files.signature_id")
                            .map_err(|_| rusqlite::Error::InvalidQuery)
                    })
                    .unwrap_or(CarvedSignatureType::ZIP),
                extension: c.get::<_, String>("extension")?,
                file_name: c.get::<_, String>("file_name")?,
                start_lba: c.get::<_, i64>("start_lba").map(|v| v.max(0) as u64)?,
                byte_offset: c.get::<_, i64>("byte_offset").map(|v| v.max(0) as u64)?,
                size_bytes: c.get::<_, i64>("size_bytes").map(|v| v.max(0) as u64)?,
                has_valid_footer: c.get::<_, i64>("has_valid_footer")? != 0,
                source_kind: c
                    .get::<_, String>("source_kind")
                    .and_then(|s| {
                        str_to_enum(&s, "carved_files.source_kind")
                            .map_err(|_| rusqlite::Error::InvalidQuery)
                    })
                    .unwrap_or(SourceKind::SourceReadOnly),
                confidence: c
                    .get::<_, String>("confidence")
                    .and_then(|s| {
                        str_to_enum(&s, "carved_files.confidence")
                            .map_err(|_| rusqlite::Error::InvalidQuery)
                    })
                    .unwrap_or(RecoveryConfidence::NULA),
                sha256: c.get::<_, String>("sha256")?,
                header_preview_hex: c.get::<_, String>("header_preview_hex")?,
                recovered_path: c.get::<_, String>("recovered_path")?,
                download_url: c.get::<_, String>("download_url")?,
            })
        })?;
        for row in rows {
            carved_files.push(row?);
        }
    }

    let lab_referral: Option<LabReferralRecord> = db
        .query_row(
            "SELECT * FROM lab_referrals WHERE session_id = ?1",
            params![session_id],
            |r| {
                Ok(LabReferralRecord {
                    session_id: r.get::<_, String>("session_id")?,
                    ticket_code: r.get::<_, String>("ticket_code")?,
                    target_lab: r.get::<_, String>("target_lab")?,
                    operator_note: r.get::<_, String>("operator_note")?,
                    escalated_at: r.get::<_, String>("escalated_at")?,
                    reason: r.get::<_, String>("reason")?,
                })
            },
        )
        .optional()?;

    let integrity_verification: Option<IntegrityVerification> = db
        .query_row(
            "SELECT * FROM integrity_verifications WHERE session_id = ?1",
            params![session_id],
            |r| {
                Ok(IntegrityVerification {
                    session_id: r.get::<_, String>("session_id")?,
                    hash_kind: r.get::<_, String>("hash_kind")?,
                    source_sha256: r.get::<_, String>("source_sha256")?,
                    image_sha256: r.get::<_, String>("image_sha256")?,
                    source_bytes: r.get::<_, i64>("source_bytes")?.max(0) as u64,
                    image_bytes: r.get::<_, i64>("image_bytes")?.max(0) as u64,
                    intact: r.get::<_, i64>("intact")? != 0,
                    sizes_match: r.get::<_, i64>("sizes_match")? != 0,
                    image_complete: r.get::<_, i64>("image_complete")? != 0,
                    source_complete: r.get::<_, i64>("source_complete")? != 0,
                    resumed: r.get::<_, i64>("resumed")? != 0,
                    verified_at: r.get::<_, String>("verified_at")?,
                })
            },
        )
        .optional()?;

    let image_recovered_pct = disk_image.as_ref().map(|img| {
        let v = 100.0 * (img.recovered_sectors + img.trim_zero_sectors) as f64
            / 1f64.max(img.total_sectors as f64);
        (v * 10.0).round() / 10.0
    });

    let device: Option<DiskDevice> = serde_json::from_str(&device_snapshot_json).unwrap_or(None);

    Ok(Some(SessionDetail {
        session: SessionSummary {
            id,
            device_id,
            device_name,
            interface_type: str_to_enum(&interface_type, "sessions.interface_type")?,
            capacity_bytes: capacity_bytes.max(0) as u64,
            created_at,
            status: str_to_enum(&status, "sessions.status")?,
            recommended_route: str_to_enum(&recommended_route, "sessions.recommended_route")?,
            current_level,
            partitions_found,
            files_found,
            deleted_files_found,
            image_recovered_pct,
            carved_files_found: Some(carved_files.len() as i64),
        },
        device,
        triage: triage_report,
        partitions,
        files,
        audit_logs,
        exports,
        disk_image,
        integrity_verification,
        carved_files,
        lab_referral,
    }))
}

pub fn get_file_entry_by_id(
    db: &Connection,
    session_id: &str,
    file_entry_id: i64,
) -> EngineResult<Option<RecoveredFileEntry>> {
    let entry = db
        .query_row(
            "SELECT * FROM file_entries WHERE session_id = ?1 AND id = ?2",
            params![session_id, file_entry_id],
            row_to_file,
        )
        .optional()?;
    Ok(entry)
}

pub fn delete_session_record(db: &Connection, session_id: &str) -> EngineResult<bool> {
    let n = db.execute("DELETE FROM sessions WHERE id = ?1", params![session_id])?;
    Ok(n > 0)
}

/// Utilidad para auditoría con timestamp actual (usada por los que registran sin device).
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)] // firma de conveniencia que refleja AuditLogEntry
pub fn audit_entry_now(
    session_id: &str,
    level: i64,
    operation: &str,
    target_device: &str,
    offset_lba: u64,
    length_bytes: u64,
    status: AuditStatus,
    detail: &str,
) -> AuditLogEntry {
    AuditLogEntry {
        id: None,
        session_id: session_id.to_string(),
        timestamp: utc_now_iso(),
        level,
        operation: operation.to_string(),
        target_device: target_device.to_string(),
        offset_lba,
        length_bytes,
        status,
        detail: detail.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_device() -> DiskDevice {
        DiskDevice {
            id: None,
            device_id: "lab-ntfs-gpt-01".to_string(),
            display_name: "Disco de laboratorio NTFS".to_string(),
            model: "LAB-NTFS".to_string(),
            serial_number: "SN-TEST-0001".to_string(),
            interface_type: DeviceInterfaceType::SataSsd,
            capacity_bytes: 8 * 1024 * 1024,
            sector_size: 512,
            total_sectors: 16384,
            source_path: "C:/tmp/lab_01_healthy_ntfs_gpt.img".to_string(),
            is_sample_lab_image: true,
            is_read_only_verified: true,
            is_system_block_device: None,
            mount_point: None,
            read_only_access_note: None,
            source_sha256: Some("0".repeat(64)),
            description: "Imagen sintética de pruebas".to_string(),
        }
    }

    fn sample_session(id: &str) -> SessionSummary {
        SessionSummary {
            id: id.to_string(),
            device_id: "lab-ntfs-gpt-01".to_string(),
            device_name: "Disco de laboratorio NTFS".to_string(),
            interface_type: DeviceInterfaceType::SataSsd,
            capacity_bytes: 8 * 1024 * 1024,
            created_at: "2026-01-01T00:00:00.000Z".to_string(),
            status: SessionStatus::TRIAJE_COMPLETADO,
            recommended_route: RecommendedRoute::Level1Logical,
            current_level: 0,
            partitions_found: 0,
            files_found: 0,
            deleted_files_found: 0,
            image_recovered_pct: None,
            carved_files_found: None,
        }
    }

    fn sample_partition() -> PartitionInfo {
        PartitionInfo {
            id: None,
            partition_index: 1,
            scheme: PartitionScheme::GPT,
            start_lba: 2048,
            sector_count: 14000,
            size_bytes: 14000 * 512,
            type_code: "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7".to_string(),
            type_description: "Microsoft Basic Data".to_string(),
            filesystem_type: FilesystemType::Ntfs,
            volume_label: "Datos".to_string(),
            is_bootable: false,
            is_encrypted: false,
            parse_warnings: vec!["aviso de prueba".to_string()],
            volume_geometry: None,
        }
    }

    fn sample_file() -> RecoveredFileEntry {
        RecoveredFileEntry {
            id: None,
            partition_index: 1,
            filesystem_type: FilesystemType::Ntfs,
            record_id: "42".to_string(),
            parent_record_id: "5".to_string(),
            name: "informe.pdf".to_string(),
            full_path: "Datos/informe.pdf".to_string(),
            is_directory: false,
            is_deleted: true,
            size_bytes: 1234,
            created_utc: Some("2026-01-01T00:00:00.000Z".to_string()),
            modified_utc: None,
            recovery_confidence: RecoveryConfidence::ALTA,
            confidence_reason: "Registro $MFT íntegro".to_string(),
            is_resident: false,
            data_runs: vec![DataRunExtent {
                lcn: 100,
                cluster_count: 2,
                byte_offset: 0,
                byte_length: 8192,
                is_sparse: false,
                is_compressed: false,
            }],
            resident_base64: None,
            warnings: Vec::new(),
            category: Some(FileCategory::DOCUMENTO),
            detected_signature_mismatch: None,
        }
    }

    #[test]
    fn session_roundtrip_in_memory() {
        let conn = get_db(Some(":memory:")).expect("DB en memoria");
        let device = sample_device();
        let session = sample_session("ses-test-1");

        create_session_record(&conn, &session, &device).expect("crear sesión");

        let detail = get_session_detail(&conn, &session.id)
            .expect("leer sesión")
            .expect("la sesión debe existir");
        assert_eq!(detail.session.id, "ses-test-1");
        assert_eq!(detail.session.status, SessionStatus::TRIAJE_COMPLETADO);
        assert_eq!(
            detail.device.as_ref().map(|d| d.device_id.as_str()),
            Some("lab-ntfs-gpt-01")
        );
        assert!(detail.partitions.is_empty());
        assert!(detail.files.is_empty());

        replace_session_analysis(&conn, &session.id, &[sample_partition()], &[sample_file()])
            .expect("guardar análisis");
        append_audit_logs(
            &conn,
            vec![audit_entry_now(
                &session.id,
                4,
                "TEST_OP",
                "lab-ntfs-gpt-01",
                0,
                4096,
                AuditStatus::Ok,
                "Entrada de auditoría de prueba",
            )],
        )
        .expect("guardar auditoría");

        let detail = get_session_detail(&conn, &session.id)
            .expect("releer sesión")
            .expect("la sesión debe existir");
        assert_eq!(detail.partitions.len(), 1);
        assert_eq!(detail.partitions[0].volume_label, "Datos");
        assert_eq!(detail.partitions[0].parse_warnings, vec!["aviso de prueba"]);
        assert_eq!(detail.files.len(), 1);
        assert_eq!(detail.files[0].name, "informe.pdf");
        assert_eq!(detail.files[0].category, Some(FileCategory::DOCUMENTO));
        assert_eq!(detail.files[0].data_runs.len(), 1);
        assert_eq!(detail.session.partitions_found, 1);
        assert_eq!(detail.session.files_found, 1);
        assert_eq!(detail.session.deleted_files_found, 1);
        assert_eq!(detail.audit_logs.len(), 1);
        assert_eq!(detail.audit_logs[0].operation, "TEST_OP");

        // Reemplazo total: no debe duplicar ni dejar huérfanos.
        replace_session_analysis(&conn, &session.id, &[], &[]).expect("reemplazar análisis");
        let detail = get_session_detail(&conn, &session.id).unwrap().unwrap();
        assert!(detail.partitions.is_empty());
        assert!(detail.files.is_empty());
    }

    #[test]
    fn integrity_verification_roundtrip_and_replace() {
        let conn = get_db(Some(":memory:")).expect("DB en memoria");
        create_session_record(&conn, &sample_session("ses-integrity"), &sample_device())
            .expect("crear sesión");

        let record = IntegrityVerification {
            session_id: "ses-integrity".to_string(),
            hash_kind: "sha256".to_string(),
            source_sha256: "a".repeat(64),
            image_sha256: "a".repeat(64),
            source_bytes: 8 * 1024 * 1024,
            image_bytes: 8 * 1024 * 1024,
            intact: true,
            sizes_match: true,
            image_complete: true,
            source_complete: true,
            resumed: false,
            verified_at: "2026-12-04T00:00:00.000Z".to_string(),
        };
        save_integrity_verification(&conn, &record).expect("guardar verificación");

        let detail = get_session_detail(&conn, "ses-integrity").unwrap().unwrap();
        let stored = detail
            .integrity_verification
            .expect("la verificación debe persistir");
        assert_eq!(stored.source_sha256, "a".repeat(64));
        assert!(stored.intact);
        assert!(!stored.resumed);

        // La segunda verificación reemplaza a la primera (una fila por sesión).
        let updated = IntegrityVerification {
            image_sha256: "b".repeat(64),
            intact: false,
            resumed: true,
            ..record
        };
        save_integrity_verification(&conn, &updated).expect("reemplazar verificación");
        let detail = get_session_detail(&conn, "ses-integrity").unwrap().unwrap();
        let stored = detail.integrity_verification.unwrap();
        assert_eq!(stored.image_sha256, "b".repeat(64));
        assert!(!stored.intact);
        assert!(stored.resumed);
    }

    #[test]
    fn session_status_list_and_delete_roundtrip() {
        let conn = get_db(Some(":memory:")).expect("DB en memoria");
        create_session_record(&conn, &sample_session("ses-test-2"), &sample_device())
            .expect("crear sesión");

        update_session_status(
            &conn,
            "ses-test-2",
            &SessionStatus::ANALISIS_COMPLETADO,
            1,
            Some(RecommendedRoute::Level1Logical),
        )
        .expect("actualizar estado");

        let detail = get_session_detail(&conn, "ses-test-2")
            .unwrap()
            .expect("la sesión debe existir");
        assert_eq!(detail.session.status, SessionStatus::ANALISIS_COMPLETADO);
        assert_eq!(detail.session.current_level, 1);

        let sessions = list_sessions(&conn).expect("listar sesiones");
        assert_eq!(sessions.len(), 1);
        assert_eq!(sessions[0].id, "ses-test-2");

        assert!(delete_session_record(&conn, "ses-test-2").expect("borrar sesión"));
        assert!(get_session_detail(&conn, "ses-test-2").unwrap().is_none());
        assert!(!delete_session_record(&conn, "ses-test-2").expect("borrado idempotente"));
    }

    #[test]
    fn reconcile_marks_stale_in_progress_as_cancelled() {
        let conn = get_db(Some(":memory:")).expect("DB en memoria");
        create_session_record(&conn, &sample_session("ses-stale"), &sample_device())
            .expect("crear sesión");
        update_session_status(
            &conn,
            "ses-stale",
            &SessionStatus::IMAGEN_EN_PROGRESO,
            2,
            None,
        )
        .expect("marcar en progreso");

        let updated = reconcile_stale_imaging(&conn).expect("reconciliar");
        assert_eq!(updated, 1);

        let detail = get_session_detail(&conn, "ses-stale")
            .unwrap()
            .expect("la sesión debe existir");
        assert_eq!(detail.session.status, SessionStatus::CANCELADO);
        assert_eq!(detail.session.current_level, 2);

        // Idempotente: una segunda pasada ya no encuentra nada que reconciliar.
        assert_eq!(reconcile_stale_imaging(&conn).expect("reconciliar"), 0);
    }

    #[test]
    fn get_session_detail_unknown_returns_none() {
        let conn = get_db(Some(":memory:")).expect("DB en memoria");
        assert!(get_session_detail(&conn, "no-existe").unwrap().is_none());
    }

    #[test]
    fn get_db_creates_parent_directory_for_custom_path() {
        let dir = std::env::temp_dir().join(format!(
            "zainder-db-parent-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let nested = dir.join("a").join("b").join("sectorguard.db");
        assert!(!dir.exists());

        let conn = get_db(Some(nested.to_string_lossy().as_ref()))
            .expect("abrir DB en ruta anidada inexistente");
        drop(conn);

        assert!(nested.is_file(), "la DB debe haberse creado en {nested:?}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
