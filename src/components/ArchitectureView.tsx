import {useEffect, useState} from 'react';
import {t} from '../i18n.ts';

interface ContractDoc {
  contractVersion: string;
  transport: string;
  operations: string[];
  errorCodes: string[];
  decisionsMarkdown: string;
}

const SQLITE_TABLES = [
  {name: 'sessions', cols: 'id, device_id, device_name, interface_type, capacity_bytes, status, recommended_route, current_level'},
  {name: 'triage_reports', cols: 'session_id, overall_risk, recommended_route, bitlocker_detected, trim_likely, mechanical_symptoms'},
  {name: 'partitions', cols: 'session_id, partition_index, scheme, start_lba, sector_count, filesystem_type, is_encrypted, volume_geometry_json'},
  {name: 'file_entries', cols: 'session_id, partition_index, record_id, full_path, is_deleted, size_bytes, recovery_confidence, data_runs_json'},
  {name: 'disk_images', cols: 'session_id, mode, total_sectors, recovered_sectors, pending_sectors, bad_sectors, image_sha256, runs_json'},
  {name: 'carved_files', cols: 'session_id, signature_id, file_name, start_lba, size_bytes, has_valid_footer, source_kind, sha256'},
  {name: 'lab_referrals', cols: 'session_id, ticket_code, target_lab, operator_note, escalated_at, reason'},
  {name: 'audit_logs', cols: 'session_id, timestamp, level, operation, offset_lba, length_bytes, status, detail'},
  {name: 'recovery_exports', cols: 'session_id, file_entry_id, file_name, destination_path, bytes_written, sha256'},
];

export function ArchitectureView() {
  const [doc, setDoc] = useState<ContractDoc | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [pingResult, setPingResult] = useState<string | null>(null);

  useEffect(() => {
    fetch('/api/contract')
      .then((r) => r.json())
      .then((data: ContractDoc) => setDoc(data))
      .catch(() => setError(t('arch.errorLoad')));
  }, []);

  const handleTestIpcChannel = async () => {
    const t0 = performance.now();
    try {
      const res = await fetch('/api/devices?scope=system');
      const data = (await res.json()) as {devices?: unknown[]; systemVolumes?: unknown[]};
      const elapsed = (performance.now() - t0).toFixed(1);
      setPingResult(
        t('arch.channelActive', {
          devices: data.devices?.length ?? 0,
          volumes: data.systemVolumes?.length ?? 0,
          ms: elapsed,
          version: doc?.contractVersion ?? '1.0.0',
        }),
      );
    } catch {
      setPingResult(t('arch.channelError'));
    }
  };

  if (error) {
    return <div className="bg-white border border-rose-200 rounded-lg p-5 text-sm text-rose-700">{error}</div>;
  }

  if (!doc) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-6 text-sm text-slate-500">
        {t('arch.loading')}
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500">{t('arch.ipcLabel')}</div>
            <h2 className="text-lg font-semibold text-slate-900 mt-0.5">
              {t('arch.specTitle', {version: doc.contractVersion})}
            </h2>
            <p className="text-sm text-slate-600 mt-1">{doc.transport}</p>
          </div>
          <button
            type="button"
            onClick={handleTestIpcChannel}
            className="px-3.5 py-2 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0"
          >
            {t('arch.testChannel')}
          </button>
        </div>

        {pingResult && (
          <div className="text-xs font-mono text-emerald-800 bg-emerald-50 border border-emerald-200 rounded-md px-3 py-2">
            {pingResult}
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 pt-3 border-t border-slate-100">
          <div>
            <h3 className="text-xs font-semibold text-slate-700 mb-2">{t('arch.operations')}</h3>
            <ul className="space-y-1 font-mono text-xs text-slate-800">
              {doc.operations.map((op) => (
                <li key={op} className="py-1 border-b border-slate-100 last:border-b-0">
                  {op}
                </li>
              ))}
            </ul>
          </div>
          <div>
            <h3 className="text-xs font-semibold text-slate-700 mb-2">{t('arch.errorCodes')}</h3>
            <ul className="space-y-1 font-mono text-xs text-slate-800">
              {doc.errorCodes.map((code) => (
                <li key={code} className="py-1 border-b border-slate-100 last:border-b-0">
                  {code}
                </li>
              ))}
            </ul>
          </div>
        </div>
      </div>

      {/* SQLite Schema Reference */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100">
          <h3 className="text-sm font-semibold text-slate-900">{t('arch.sqliteTitle')}</h3>
          <p className="text-xs text-slate-500 mt-0.5">
            {t('arch.sqliteSubtitlePrefix')}<span className="font-mono">data/sectorguard.db</span>{t('arch.sqliteSubtitleSuffix')}
          </p>
        </div>
        <div className="divide-y divide-slate-100">
          {SQLITE_TABLES.map((tbl) => (
            <div key={tbl.name} className="px-5 py-3 flex flex-col sm:flex-row sm:items-center gap-2">
              <span className="font-mono text-xs font-semibold text-slate-900 w-44 shrink-0">{tbl.name}</span>
              <span className="font-mono text-xs text-slate-600">{tbl.cols}</span>
            </div>
          ))}
        </div>
      </div>

      <div className="bg-white border border-slate-200 rounded-lg p-5">
        <h3 className="text-base font-semibold text-slate-900 mb-3">
          {t('arch.decisions')}
        </h3>
        <pre className="whitespace-pre-wrap font-mono text-xs leading-relaxed text-slate-700 bg-slate-50 border border-slate-200 rounded-md p-4 overflow-x-auto">
          {doc.decisionsMarkdown}
        </pre>
      </div>
    </div>
  );
}
