import {
  Activity,
  Archive,
  Download,
  Eye,
  FileText,
  Folder,
  FolderOpen,
  HardDrive,
  Layers,
  Search,
  Terminal,
  X,
} from 'lucide-react';
import {useEffect, useMemo, useRef, useState, type ReactNode} from 'react';
import {withToken} from '../security.ts';
import {t, type MessageKey} from '../i18n.ts';
import {
  type DeepScanResult,
  type DiskEntropySegment,
  type FileCategory,
  formatBytes,
  formatIsoShort,
  type PartitionInfo,
  type RawSearchMatch,
  type RecoveredFileEntry,
  type RecoveryExportRecord,
  type SectorHexDump,
} from '../types.ts';

export interface FilePreviewData {
  bytesRead: number;
  isLikelyText: boolean;
  textPreview: string;
  hexLines: Array<{offsetHex: string; bytesHex: string; ascii: string}>;
  sha256: string;
}

interface ExplorerViewProps {
  sessionId: string;
  totalSectors: number;
  partitions: PartitionInfo[];
  files: RecoveredFileEntry[];
  exportsList: RecoveryExportRecord[];
  externalHexJump?: {lba: number; seq: number} | null;
  onRecoverFile: (fileEntryId: number) => Promise<void>;
  onRecoverBundle: (fileEntryIds: number[]) => Promise<void>;
  onPreviewFile: (fileEntryId: number) => Promise<FilePreviewData | null>;
  onInspectSector: (lba: number) => Promise<SectorHexDump | null>;
  onDeepScanComplete?: () => Promise<void>;
  stageNav?: ReactNode;
}

const CONFIDENCE_RANK: Record<string, number> = {
  ALTA: 3,
  MEDIA: 2,
  BAJA: 1,
  NULA: 0,
};

const CATEGORY_LABELS: Record<FileCategory, MessageKey> = {
  DOCUMENTO: 'explore.catDocumento',
  IMAGEN: 'explore.catImagen',
  AUDIO_VIDEO: 'explore.catAudioVideo',
  COMPRIMIDO: 'explore.catComprimido',
  BASE_DATOS: 'explore.catBaseDatos',
  SISTEMA: 'explore.catSistema',
  OTRO: 'explore.catOtro',
};

export function ExplorerView({
  sessionId,
  totalSectors,
  partitions,
  files,
  exportsList,
  externalHexJump,
  onRecoverFile,
  onRecoverBundle,
  onPreviewFile,
  onInspectSector,
  onDeepScanComplete,
  stageNav,
}: ExplorerViewProps) {
  const [activeTool, setActiveTool] = useState<'logical' | 'deep_scan' | 'raw_search' | 'entropy'>('logical');
  const [filterMode, setFilterMode] = useState<'all' | 'deleted' | 'active'>('all');
  const [confidenceFilter, setConfidenceFilter] = useState<'all' | 'recoverable' | 'degraded'>('all');
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | FileCategory>('ALL');
  const [hideDuplicates, setHideDuplicates] = useState(false);
  const [sortBy, setSortBy] = useState<'path' | 'size' | 'confidence'>('path');
  const [selectedPartition, setSelectedPartition] = useState<number | 'all'>('all');
  const [currentFolder, setCurrentFolder] = useState<string>('');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [recoveringId, setRecoveringId] = useState<number | null>(null);
  const [exportingBundle, setExportingBundle] = useState(false);

  // Advanced forensic tools state
  const [deepScanning, setDeepScanning] = useState(false);
  const [deepScanResult, setDeepScanResult] = useState<DeepScanResult | null>(null);
  const [deepScanError, setDeepScanError] = useState<string | null>(null);

  const [rawQuery, setRawQuery] = useState('');
  const [rawEncoding, setRawEncoding] = useState<'ASCII' | 'UTF16LE' | 'HEX'>('ASCII');
  const [rawSearching, setRawSearching] = useState(false);
  const [rawMatches, setRawMatches] = useState<RawSearchMatch[]>([]);
  const [rawScannedBytes, setRawScannedBytes] = useState<number | null>(null);
  const [rawError, setRawError] = useState<string | null>(null);

  const [entropyLoading, setEntropyLoading] = useState(false);
  const [entropySegments, setEntropySegments] = useState<DiskEntropySegment[]>([]);
  const [averageEntropy, setAverageEntropy] = useState<number | null>(null);
  const [entropyError, setEntropyError] = useState<string | null>(null);

  const [previewTarget, setPreviewTarget] = useState<RecoveredFileEntry | null>(null);
  const [previewData, setPreviewData] = useState<FilePreviewData | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const previewPanelRef = useRef<HTMLDivElement | null>(null);
  const previewTriggerRef = useRef<HTMLElement | null>(null);

  const [hexDump, setHexDump] = useState<SectorHexDump | null>(null);
  const [hexLbaInput, setHexLbaInput] = useState('0');
  const [loadingHex, setLoadingHex] = useState(false);
  const [copiedSha, setCopiedSha] = useState<string | null>(null);

  const onlyFiles = useMemo(() => files.filter((f) => !f.isDirectory), [files]);
  const deletedCount = useMemo(() => onlyFiles.filter((f) => f.isDeleted).length, [onlyFiles]);

  const folderTree = useMemo(() => {
    const dirs = files
      .filter((f) => f.isDirectory && (selectedPartition === 'all' || f.partitionIndex === selectedPartition))
      .map((d) => ({
        path: d.fullPath,
        name: d.name,
        isDeleted: d.isDeleted,
        depth: d.fullPath.split('/').filter(Boolean).length,
      }));
    const uniqueMap = new Map<string, {path: string; name: string; isDeleted: boolean; depth: number}>();
    for (const d of dirs) {
      if (!uniqueMap.has(d.path)) uniqueMap.set(d.path, d);
    }
    return Array.from(uniqueMap.values()).sort((a, b) => a.path.localeCompare(b.path));
  }, [files, selectedPartition]);

  const folderCounts = useMemo(() => {
    const map = new Map<string, {total: number; deleted: number}>();
    for (const f of onlyFiles) {
      if (selectedPartition !== 'all' && f.partitionIndex !== selectedPartition) continue;
      const rootEntry = map.get('') ?? {total: 0, deleted: 0};
      rootEntry.total++;
      if (f.isDeleted) rootEntry.deleted++;
      map.set('', rootEntry);

      const parts = f.fullPath.split('/').filter(Boolean);
      for (let i = 1; i < parts.length; i++) {
        const prefix = '/' + parts.slice(0, i).join('/');
        const entry = map.get(prefix) ?? {total: 0, deleted: 0};
        entry.total++;
        if (f.isDeleted) entry.deleted++;
        map.set(prefix, entry);
      }
    }
    return map;
  }, [onlyFiles, selectedPartition]);

  const filteredFiles = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    const seenDedup = new Set<string>();
    const list = files.filter((f) => {
      if (selectedPartition !== 'all' && f.partitionIndex !== selectedPartition) return false;
      if (currentFolder && f.fullPath !== currentFolder && !f.fullPath.startsWith(currentFolder + '/')) {
        return false;
      }
      if (currentFolder && f.fullPath === currentFolder) return false;
      if (filterMode === 'deleted' && !f.isDeleted) return false;
      if (filterMode === 'active' && f.isDeleted) return false;
      if (!f.isDirectory && categoryFilter !== 'ALL' && (f.category ?? 'OTRO') !== categoryFilter) {
        return false;
      }
      if (confidenceFilter === 'recoverable' && !f.isDirectory) {
        if (f.recoveryConfidence !== 'ALTA' && f.recoveryConfidence !== 'MEDIA') return false;
      }
      if (confidenceFilter === 'degraded' && !f.isDirectory) {
        if (f.recoveryConfidence !== 'BAJA' && f.recoveryConfidence !== 'NULA') return false;
      }
      if (q && !f.fullPath.toLowerCase().includes(q) && !f.name.toLowerCase().includes(q)) return false;
      if (hideDuplicates && !f.isDirectory) {
        const key = `${f.name.toLowerCase()}|${f.sizeBytes}|${f.dataRuns[0]?.byteOffset ?? -1}`;
        if (seenDedup.has(key)) return false;
        seenDedup.add(key);
      }
      return true;
    });

    if (sortBy === 'size') {
      return [...list].sort((a, b) => Number(a.isDirectory) - Number(b.isDirectory) || b.sizeBytes - a.sizeBytes);
    }
    if (sortBy === 'confidence') {
      return [...list].sort(
        (a, b) =>
          Number(a.isDirectory) - Number(b.isDirectory) ||
          (CONFIDENCE_RANK[b.recoveryConfidence] ?? 0) - (CONFIDENCE_RANK[a.recoveryConfidence] ?? 0),
      );
    }
    return list;
  }, [
    files,
    filterMode,
    confidenceFilter,
    categoryFilter,
    hideDuplicates,
    sortBy,
    selectedPartition,
    currentFolder,
    searchQuery,
  ]);

  const recoverableFilteredIds = useMemo(
    () =>
      filteredFiles
        .filter(
          (f) =>
            !f.isDirectory &&
            f.id !== undefined &&
            f.recoveryConfidence !== 'NULA' &&
            (f.isResident || f.dataRuns.length > 0),
        )
        .map((f) => f.id as number),
    [filteredFiles],
  );

  const recoverableDeletedIds = useMemo(
    () =>
      filteredFiles
        .filter(
          (f) =>
            !f.isDirectory &&
            f.isDeleted &&
            f.id !== undefined &&
            f.recoveryConfidence !== 'NULA' &&
            (f.isResident || f.dataRuns.length > 0),
        )
        .map((f) => f.id as number),
    [filteredFiles],
  );

  const copySha256 = async (sha: string) => {
    try {
      await navigator.clipboard?.writeText(sha);
      setCopiedSha(sha);
      setTimeout(() => setCopiedSha((curr) => (curr === sha ? null : curr)), 1800);
    } catch {
      // Clipboard unavailable in restricted context
    }
  };

  const toggleSelectId = (id: number) => {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const toggleSelectAllVisible = () => {
    const allSelected =
      recoverableFilteredIds.length > 0 && recoverableFilteredIds.every((id) => selectedIds.has(id));
    if (allSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(recoverableFilteredIds));
    }
  };

  const handleOpenLba = async (lba: number) => {
    setHexLbaInput(String(lba));
    setLoadingHex(true);
    try {
      const dump = await onInspectSector(lba);
      if (dump) {
        setHexDump(dump);
        document.getElementById('hex-inspector')?.scrollIntoView({behavior: 'smooth', block: 'nearest'});
      }
    } finally {
      setLoadingHex(false);
    }
  };

  useEffect(() => {
    if (!externalHexJump) return;
    void (async () => {
      setHexLbaInput(String(externalHexJump.lba));
      setLoadingHex(true);
      try {
        const dump = await onInspectSector(externalHexJump.lba);
        if (dump) setHexDump(dump);
        document.getElementById('hex-inspector')?.scrollIntoView({behavior: 'smooth', block: 'nearest'});
      } finally {
        setLoadingHex(false);
      }
    })();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalHexJump?.seq]);

  const handleRecoverClick = async (entryId?: number) => {
    if (!entryId) return;
    setRecoveringId(entryId);
    try {
      await onRecoverFile(entryId);
    } finally {
      setRecoveringId(null);
    }
  };

  const handleExportBundleClick = async () => {
    const ids = Array.from(selectedIds);
    if (ids.length === 0) return;
    setExportingBundle(true);
    try {
      await onRecoverBundle(ids);
      setSelectedIds(new Set());
    } finally {
      setExportingBundle(false);
    }
  };

  const handleOpenPreview = async (entry: RecoveredFileEntry, trigger?: HTMLElement) => {
    if (!entry.id) return;
    if (trigger) previewTriggerRef.current = trigger;
    setPreviewTarget(entry);
    setLoadingPreview(true);
    setPreviewData(null);
    try {
      const data = await onPreviewFile(entry.id);
      setPreviewData(data);
    } finally {
      setLoadingPreview(false);
    }
  };

  const closePreview = () => {
    setPreviewTarget(null);
    setPreviewData(null);
  };

  // Accesibilidad: al abrir la vista previa el foco entra en el panel y al
  // cerrarla vuelve al botón que la abrió. Escape también la cierra.
  useEffect(() => {
    if (previewTarget) {
      previewPanelRef.current?.focus();
    } else if (previewTriggerRef.current?.isConnected) {
      previewTriggerRef.current.focus();
    }
  }, [previewTarget]);

  const handleRunDeepScan = async () => {
    setDeepScanning(true);
    setDeepScanError(null);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/deep-scan`, {
        method: 'POST',
      });
      const data = (await res.json()) as {deepScan?: DeepScanResult; error?: string};
      if (!res.ok) throw new Error(data.error ?? t('explore.deepErrorRun'));
      if (data.deepScan) setDeepScanResult(data.deepScan);
      if (onDeepScanComplete) await onDeepScanComplete();
    } catch (err) {
      setDeepScanError(err instanceof Error ? err.message : t('explore.deepError'));
    } finally {
      setDeepScanning(false);
    }
  };

  const handleRunRawSearch = async () => {
    if (!rawQuery.trim()) return;
    setRawSearching(true);
    setRawError(null);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/search`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({query: rawQuery.trim(), encoding: rawEncoding, maxMatches: 80}),
      });
      const data = (await res.json()) as {
        matches?: RawSearchMatch[];
        scannedBytes?: number;
        error?: string;
      };
      if (!res.ok) throw new Error(data.error ?? t('explore.rawErrorRun'));
      setRawMatches(data.matches ?? []);
      setRawScannedBytes(data.scannedBytes ?? null);
    } catch (err) {
      setRawError(err instanceof Error ? err.message : t('explore.rawError'));
    } finally {
      setRawSearching(false);
    }
  };

  const handleComputeEntropy = async () => {
    setEntropyLoading(true);
    setEntropyError(null);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/entropy?segments=64`);
      const data = (await res.json()) as {
        segments?: DiskEntropySegment[];
        averageEntropy?: number;
        error?: string;
      };
      if (!res.ok) throw new Error(data.error ?? t('explore.entropyErrorRun'));
      setEntropySegments(data.segments ?? []);
      setAverageEntropy(data.averageEntropy ?? null);
    } catch (err) {
      setEntropyError(err instanceof Error ? err.message : t('explore.entropyError'));
    } finally {
      setEntropyLoading(false);
    }
  };

  const safeTotalSectors = Math.max(1, totalSectors);
  const activeCount = onlyFiles.length - deletedCount;

  return (
    <div className="space-y-6">
      {stageNav}

      {/* Level 1 Summary Strip */}
      <div className="bg-white border border-slate-200 rounded-lg grid grid-cols-2 md:grid-cols-4 divide-y md:divide-y-0 md:divide-x divide-slate-100">
        <div className="p-4">
          <div className="text-xs text-slate-500">{t('explore.partitions')}</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-slate-900 mt-1">
            {partitions.length}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">{t('explore.activeFiles')}</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-slate-900 mt-1">
            {activeCount}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">{t('explore.deletedFiles')}</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-amber-700 mt-1">
            {deletedCount}
          </div>
        </div>
        <div className="p-4">
          <div className="text-xs text-slate-500">{t('explore.exports')}</div>
          <div className="text-2xl font-mono font-semibold tabular-nums text-emerald-700 mt-1">
            {exportsList.length}
          </div>
        </div>
      </div>

      {/* Advanced Recovery Suite Mode Switcher */}
      <div className="bg-white border border-slate-200 rounded-lg p-1.5 flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          onClick={() => setActiveTool('logical')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer ${
            activeTool === 'logical'
              ? 'bg-slate-900 text-white'
              : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
          }`}
        >
          <FolderOpen className="w-3.5 h-3.5" />
          <span>{t('explore.tabLogical')}</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTool('deep_scan')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer ${
            activeTool === 'deep_scan'
              ? 'bg-slate-900 text-white'
              : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
          }`}
        >
          <Layers className="w-3.5 h-3.5" />
          <span>{t('explore.tabDeep')}</span>
        </button>
        <button
          type="button"
          onClick={() => setActiveTool('raw_search')}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer ${
            activeTool === 'raw_search'
              ? 'bg-slate-900 text-white'
              : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
          }`}
        >
          <Search className="w-3.5 h-3.5" />
          <span>{t('explore.tabRaw')}</span>
        </button>
        <button
          type="button"
          onClick={() => {
            setActiveTool('entropy');
            if (entropySegments.length === 0 && !entropyLoading) {
              void handleComputeEntropy();
            }
          }}
          className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-md transition-colors cursor-pointer ${
            activeTool === 'entropy'
              ? 'bg-slate-900 text-white'
              : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
          }`}
        >
          <Activity className="w-3.5 h-3.5" />
          <span>{t('explore.tabEntropy')}</span>
        </button>
      </div>

      {activeTool === 'deep_scan' && (
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                {t('explore.deepTitle')}
              </h2>
              <p className="text-sm text-slate-600 mt-1">
                {t('explore.deepBodyPrefix')}<span className="font-mono">FILE</span>{t('explore.deepBodySuffix')}
              </p>
            </div>
            <button
              type="button"
              disabled={deepScanning}
              onClick={handleRunDeepScan}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
            >
              {deepScanning ? t('explore.deepScanning') : t('explore.deepRun')}
            </button>
          </div>

          {deepScanError && (
            <div className="p-3 bg-rose-50 border border-rose-200 rounded-md text-xs text-rose-800">{deepScanError}</div>
          )}

          {deepScanResult && (
            <div className="space-y-4 pt-3 border-t border-slate-100">
              <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
                <div>
                  <div className="text-slate-500">{t('explore.candidates')}</div>
                  <div className="font-mono text-lg font-semibold text-slate-900 mt-0.5">
                    {deepScanResult.lostPartitions.length}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">{t('explore.importedPartitions')}</div>
                  <div className="font-mono text-lg font-semibold text-blue-700 mt-0.5">
                    {deepScanResult.importedPartitionsCount}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">{t('explore.orphanMft')}</div>
                  <div className="font-mono text-lg font-semibold text-amber-700 mt-0.5">
                    {deepScanResult.orphanMftCount}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500">{t('explore.addedFiles')}</div>
                  <div className="font-mono text-lg font-semibold text-emerald-700 mt-0.5">
                    {deepScanResult.importedFilesCount}
                  </div>
                </div>
              </div>

              {deepScanResult.lostPartitions.length > 0 && (
                <div className="overflow-x-auto border border-slate-200 rounded-md">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                      <tr>
                        <th className="py-2 px-4 font-medium">{t('imaging.thStart')}</th>
                        <th className="py-2 px-4 font-medium">{t('explore.thSystem')}</th>
                        <th className="py-2 px-4 font-medium">{t('triage.status')}</th>
                        <th className="py-2 px-4 font-medium">{t('explore.thEstCapacity')}</th>
                        <th className="py-2 px-4 font-medium">{t('explore.thDetail')}</th>
                        <th className="py-2 px-4 font-medium text-right">Hex</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                      {deepScanResult.lostPartitions.map((cand, i) => (
                        <tr key={`${cand.startLba}-${i}`} className="hover:bg-slate-50">
                          <td className="py-2 px-4 text-slate-900 font-medium">{cand.startLba}</td>
                          <td className="py-2 px-4 text-slate-800">{cand.filesystemType}</td>
                          <td className="py-2 px-4 font-sans">
                            {cand.alreadyMapped ? t('explore.alreadyMapped') : t('explore.newLost')}
                            {cand.isBackupBootSector ? t('explore.backupSuffix') : ''}
                          </td>
                          <td className="py-2 px-4 text-slate-700">{formatBytes(cand.sizeBytes)}</td>
                          <td className="py-2 px-4 font-sans text-slate-600">{cand.detail}</td>
                          <td className="py-2 px-4 text-right font-sans">
                            <button
                              type="button"
                              onClick={() => void handleOpenLba(cand.startLba)}
                              className="text-blue-600 hover:underline cursor-pointer"
                            >
                              {t('imaging.viewLba', {lba: cand.startLba})}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {activeTool === 'raw_search' && (
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              {t('explore.rawTitle')}
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              {t('explore.rawBodyPrefix')}<span className="font-mono">UTF-16LE</span>{t('explore.rawBodyMiddle')}
            </p>
          </div>

          <form
            onSubmit={(e) => {
              e.preventDefault();
              void handleRunRawSearch();
            }}
            className="flex flex-wrap items-center gap-3"
          >
            <select
              value={rawEncoding}
              onChange={(e) => setRawEncoding(e.target.value as 'ASCII' | 'UTF16LE' | 'HEX')}
              aria-label={t('explore.rawEncodingAria')}
              className="px-3 py-2 text-xs font-mono border border-slate-300 rounded-md bg-white text-slate-800"
            >
              <option value="ASCII">ASCII / UTF-8</option>
              <option value="UTF16LE">UTF-16LE (NTFS)</option>
              <option value="HEX">{t('explore.rawEncodingHex')}</option>
            </select>
            <input
              type="text"
              value={rawQuery}
              onChange={(e) => setRawQuery(e.target.value)}
              aria-label={t('explore.rawQueryAria')}
              placeholder={
                rawEncoding === 'HEX' ? t('explore.rawPlaceholderHex') : t('explore.rawPlaceholder')
              }
              className="flex-1 min-w-60 px-3 py-2 text-xs font-mono border border-slate-300 rounded-md bg-white text-slate-900"
            />
            <button
              type="submit"
              disabled={rawSearching || !rawQuery.trim()}
              className="px-4 py-2 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md disabled:opacity-50 cursor-pointer whitespace-nowrap"
            >
              {rawSearching ? t('explore.searching') : t('explore.searchRun')}
            </button>
          </form>

          {rawError && (
            <div className="p-3 bg-rose-50 border border-rose-200 rounded-md text-xs text-rose-800">{rawError}</div>
          )}

          {rawScannedBytes !== null && (
            <div className="space-y-2 pt-2 border-t border-slate-100">
              <div className="text-xs font-mono text-slate-500">
                {t('explore.rawSummary', {
                  matches: rawMatches.length,
                  bytes: formatBytes(rawScannedBytes),
                })}
              </div>
              {rawMatches.length > 0 && (
                <div className="overflow-x-auto border border-slate-200 rounded-md max-h-72 overflow-y-auto">
                  <table className="w-full text-xs text-left">
                    <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 sticky top-0">
                      <tr>
                        <th className="py-2 px-4 font-medium">#</th>
                        <th className="py-2 px-4 font-medium text-right">LBA</th>
                        <th className="py-2 px-4 font-medium">{t('explore.thOffsetHex')}</th>
                        <th className="py-2 px-4 font-medium">{t('explore.thContext')}</th>
                        <th className="py-2 px-4 font-medium text-right">{t('imaging.thInspect')}</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                      {rawMatches.map((m) => (
                        <tr key={`${m.matchIndex}-${m.byteOffset}`} className="hover:bg-slate-50">
                          <td className="py-2 px-4 text-slate-500">{m.matchIndex}</td>
                          <td className="py-2 px-4 text-right font-semibold text-slate-900">{m.lba}</td>
                          <td className="py-2 px-4 text-slate-600">0x{m.byteOffset.toString(16).toUpperCase()}</td>
                          <td className="py-2 px-4 text-slate-800 max-w-md truncate">{m.snippetAscii}</td>
                          <td className="py-2 px-4 text-right font-sans">
                            <button
                              type="button"
                              onClick={() => void handleOpenLba(m.lba)}
                              className="text-blue-600 hover:underline cursor-pointer"
                            >
                              {t('explore.openLba', {lba: m.lba})}
                            </button>
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {activeTool === 'entropy' && (
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
          <div className="flex flex-wrap items-start justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                {t('explore.entropyTitle')}
              </h2>
              <p className="text-sm text-slate-600 mt-1">
                {t('explore.entropyBody')}
              </p>
            </div>
            <button
              type="button"
              disabled={entropyLoading}
              onClick={handleComputeEntropy}
              className="px-4 py-2 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
            >
              {entropyLoading ? t('explore.calculating') : t('explore.recalc')}
            </button>
          </div>

          {entropyError && (
            <div className="p-3 bg-rose-50 border border-rose-200 rounded-md text-xs text-rose-800">{entropyError}</div>
          )}

          {entropySegments.length > 0 && (
            <div className="space-y-3 pt-2 border-t border-slate-100">
              <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600">
                <span className="font-mono tabular-nums">
                  {t('explore.avgEntropyPrefix')} <strong className="text-slate-900">{averageEntropy ?? 0}{t('explore.avgEntropySuffix')}</strong>
                </span>
                <div className="flex flex-wrap items-center gap-4">
                  <span>{t('explore.legendEmpty')}</span>
                  <span>{t('explore.legendStructured')}</span>
                  <span>{t('explore.legendMedia')}</span>
                  <span>{t('explore.legendEncrypted')}</span>
                </div>
              </div>

              <div className="grid grid-cols-8 sm:grid-cols-16 gap-1">
                {entropySegments.map((seg) => {
                  const bg =
                    seg.classification === 'ZERO_TRIM'
                      ? 'bg-slate-200 text-slate-700 hover:bg-slate-300'
                      : seg.classification === 'LOW_STRUCTURED'
                        ? 'bg-blue-500 text-white hover:bg-blue-600'
                        : seg.classification === 'BINARY_MEDIA'
                          ? 'bg-amber-500 text-white hover:bg-amber-600'
                          : 'bg-rose-600 text-white hover:bg-rose-700';
                  return (
                    <button
                      key={seg.segmentIndex}
                      type="button"
                      onClick={() => void handleOpenLba(seg.startLba)}
                      title={t('explore.segTitle', {
                        idx: seg.segmentIndex + 1,
                        start: seg.startLba,
                        end: seg.endLba,
                        bits: seg.shannonEntropy,
                        pct: Math.round(seg.zeroRatio * 100),
                        classification: seg.classification,
                      })}
                      className={`h-8 rounded-xs text-[10px] font-mono tabular-nums cursor-pointer transition-opacity ${bg}`}
                    >
                      {seg.shannonEntropy.toFixed(1)}
                    </button>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}

      {activeTool === 'logical' && (
        <>

      {/* Partition Table + Visual LBA Map */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-semibold text-slate-900">{t('explore.partTitle')}</h2>
            <p className="text-xs text-slate-500 mt-0.5">
              {t('explore.partSubtitle')}
            </p>
          </div>
          <button
            type="button"
            onClick={() => handleOpenLba(0)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap shrink-0"
          >
            <Terminal className="w-3.5 h-3.5" />
            <span>{t('explore.inspectMbr')}</span>
          </button>
        </div>

        {/* Visual Proportional LBA Layout Bar */}
        {partitions.length > 0 && (
          <div className="px-5 py-3.5 border-b border-slate-100 bg-slate-50/50 space-y-2">
            <div className="flex items-center justify-between text-xs text-slate-500 font-mono tabular-nums">
              <span>{t('explore.lbaMap', {last: safeTotalSectors - 1})}</span>
              <span>{t('explore.partCount', {count: partitions.length})}</span>
            </div>
            <div className="w-full h-8 bg-slate-100 border border-slate-200 rounded flex overflow-hidden">
              {partitions[0].startLba > 0 && (
                <button
                  type="button"
                  onClick={() => handleOpenLba(0)}
                  title={t('explore.mbrTitle', {last: partitions[0].startLba - 1})}
                  style={{
                    width: `${Math.max(4, (partitions[0].startLba / safeTotalSectors) * 100)}%`,
                  }}
                  className="h-full bg-slate-200 hover:bg-slate-300 border-r border-slate-300 text-[11px] font-mono text-slate-700 flex items-center justify-center truncate px-1 transition-colors"
                >
                  MBR/GPT
                </button>
              )}
              {partitions.map((p) => {
                const widthPct = Math.max(8, (p.sectorCount / safeTotalSectors) * 100);
                const bgTone = p.isEncrypted
                  ? 'bg-amber-100 hover:bg-amber-200 text-amber-950 border-amber-300'
                  : 'bg-blue-50 hover:bg-blue-100 text-blue-950 border-blue-200';
                return (
                  <button
                    key={p.partitionIndex}
                    type="button"
                    onClick={() => handleOpenLba(p.startLba)}
                    title={t('explore.partTitleAttr', {
                      idx: p.partitionIndex,
                      fs: p.filesystemType,
                      start: p.startLba,
                      end: p.startLba + p.sectorCount - 1,
                    })}
                    style={{width: `${widthPct}%`}}
                    className={`h-full border-r text-xs font-mono tabular-nums flex items-center justify-center truncate px-2 transition-colors ${bgTone}`}
                  >
                    {t('explore.partBar', {
                      idx: p.partitionIndex,
                      fs: p.filesystemType,
                      size: formatBytes(p.sizeBytes),
                    })}
                  </button>
                );
              })}
            </div>
          </div>
        )}

        {partitions.length === 0 ? (
          <div className="px-5 py-6 text-sm text-slate-500">
            {t('explore.noPartitions')}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500">
                <tr>
                  <th className="py-2.5 px-5 font-medium">#</th>
                  <th className="py-2.5 px-4 font-medium">{t('explore.thScheme')}</th>
                  <th className="py-2.5 px-4 font-medium">{t('explore.thLabelType')}</th>
                  <th className="py-2.5 px-4 font-medium">{t('explore.thFilesystem')}</th>
                  <th className="py-2.5 px-4 font-medium text-right">{t('imaging.thStart')}</th>
                  <th className="py-2.5 px-4 font-medium text-right">{t('explore.thCapacity')}</th>
                  <th className="py-2.5 px-5 font-medium text-right">{t('imaging.thInspect')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {partitions.map((p) => (
                  <tr key={p.partitionIndex} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-5 font-mono tabular-nums text-slate-500">{p.partitionIndex}</td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-700">{p.scheme}</td>
                    <td className="py-2.5 px-4">
                      <div className="font-medium text-slate-900">{p.volumeLabel || p.typeDescription}</div>
                      <div className="text-xs text-slate-500 font-mono truncate max-w-xs">{p.typeCode}</div>
                      {p.parseWarnings.length > 0 && (
                        <div className="text-xs text-amber-700 mt-0.5">{p.parseWarnings[0]}</div>
                      )}
                    </td>
                    <td className="py-2.5 px-4">
                      <span className={`text-xs font-medium ${p.isEncrypted ? 'text-amber-700' : 'text-slate-900'}`}>
                        {p.isEncrypted ? t('explore.bitlockerFlag') : p.filesystemType}
                      </span>
                      {p.volumeGeometry && (
                        <div className="text-xs text-slate-500 font-mono tabular-nums mt-0.5">
                          {t('explore.cluster', {
                            bytes: p.volumeGeometry.bytesPerCluster,
                            spc: p.volumeGeometry.sectorsPerCluster,
                            bps: p.volumeGeometry.bytesPerSector,
                          })}
                        </div>
                      )}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-700">
                      {p.startLba}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-900">
                      {formatBytes(p.sizeBytes)}
                    </td>
                    <td className="py-2.5 px-5 text-right">
                      <div className="inline-flex items-center gap-3">
                        <button
                          type="button"
                          onClick={() => handleOpenLba(p.startLba)}
                          className="text-xs font-medium text-blue-600 hover:text-blue-800 whitespace-nowrap"
                        >
                          {t('explore.vbrLba', {lba: p.startLba})}
                        </button>
                        {p.volumeGeometry?.metadataStartLba !== undefined && (
                          <button
                            type="button"
                            onClick={() => handleOpenLba(p.volumeGeometry!.metadataStartLba!)}
                            className="text-xs font-medium text-slate-700 hover:text-slate-900 whitespace-nowrap"
                          >
                            {t('explore.metaLba', {
                              label: p.volumeGeometry.metadataLabel ?? t('explore.meta'),
                              lba: p.volumeGeometry.metadataStartLba,
                            })}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* File Explorer */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">{t('explore.fileTitle')}</h2>
            <div className="text-xs text-slate-500 mt-0.5 flex items-center gap-2">
              <span className="font-mono tabular-nums">{t('explore.fileCount', {count: onlyFiles.length})}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums text-amber-700">{t('explore.deletedCount', {count: deletedCount})}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            {recoverableDeletedIds.length > 0 && (
              <button
                type="button"
                onClick={() => setSelectedIds(new Set(recoverableDeletedIds))}
                className="px-3 py-1.5 text-xs font-medium text-amber-800 bg-amber-50 hover:bg-amber-100 rounded-md transition-colors whitespace-nowrap shrink-0"
              >
                {t('explore.selectDeleted', {count: recoverableDeletedIds.length})}
              </button>
            )}
            {selectedIds.size > 0 && (
              <button
                type="button"
                disabled={exportingBundle}
                onClick={handleExportBundleClick}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-blue-600 hover:bg-blue-700 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                <Archive className="w-3.5 h-3.5" />
                <span>
                  {exportingBundle
                    ? t('explore.packagingZip')
                    : t('explore.exportSelected', {count: selectedIds.size})}
                </span>
              </button>
            )}

            {/* Segmented Filter Control */}
            <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => setFilterMode('all')}
                className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  filterMode === 'all' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {t('explore.filterAll')}
              </button>
              <button
                type="button"
                onClick={() => setFilterMode('deleted')}
                className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  filterMode === 'deleted'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {t('explore.filterDeleted')}
              </button>
              <button
                type="button"
                onClick={() => setFilterMode('active')}
                className={`px-3 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap shrink-0 ${
                  filterMode === 'active'
                    ? 'bg-white text-slate-900 shadow-xs'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {t('explore.filterActive')}
              </button>
            </div>

            {partitions.length > 1 && (
              <select
                value={selectedPartition}
                onChange={(e) =>
                  setSelectedPartition(e.target.value === 'all' ? 'all' : Number(e.target.value))
                }
                aria-label={t('explore.filterPartitionAria')}
                className="text-xs border border-slate-300 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
              >
                <option value="all">{t('explore.allPartitions')}</option>
                {partitions.map((p) => (
                  <option key={p.partitionIndex} value={p.partitionIndex}>
                    {t('explore.partitionOption', {idx: p.partitionIndex, fs: p.filesystemType})}
                  </option>
                ))}
              </select>
            )}

            <select
              value={confidenceFilter}
              onChange={(e) => setConfidenceFilter(e.target.value as 'all' | 'recoverable' | 'degraded')}
              aria-label={t('explore.filterConfidenceAria')}
              className="text-xs border border-slate-300 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
            >
              <option value="all">{t('explore.confidenceAll')}</option>
              <option value="recoverable">{t('explore.confidenceRecoverable')}</option>
              <option value="degraded">{t('explore.confidenceDegraded')}</option>
            </select>

            <select
              value={sortBy}
              onChange={(e) => setSortBy(e.target.value as 'path' | 'size' | 'confidence')}
              aria-label={t('explore.sortAria')}
              className="text-xs border border-slate-300 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
            >
              <option value="path">{t('explore.sortPath')}</option>
              <option value="size">{t('explore.sortSize')}</option>
              <option value="confidence">{t('explore.sortConfidence')}</option>
            </select>

            <select
              value={categoryFilter}
              onChange={(e) => setCategoryFilter(e.target.value as 'ALL' | FileCategory)}
              aria-label={t('explore.filterCategoryAria')}
              className="text-xs border border-slate-300 rounded-md px-2.5 py-1.5 bg-white text-slate-700"
            >
              <option value="ALL">{t('explore.allCategories')}</option>
              {(Object.keys(CATEGORY_LABELS) as FileCategory[]).map((cat) => (
                <option key={cat} value={cat}>
                  {t(CATEGORY_LABELS[cat])}
                </option>
              ))}
            </select>

            <label className="inline-flex items-center gap-1.5 text-xs text-slate-700 cursor-pointer px-1">
              <input
                type="checkbox"
                checked={hideDuplicates}
                onChange={(e) => setHideDuplicates(e.target.checked)}
                className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
              />
              <span>{t('explore.hideDuplicates')}</span>
            </label>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                aria-label={t('explore.searchAria')}
                placeholder={t('explore.searchPlaceholder')}
                className="pl-8 pr-3 py-1.5 text-xs border border-slate-300 rounded-md bg-white text-slate-900 placeholder:text-slate-400 w-48 focus:outline-none focus:border-blue-500"
              />
            </div>
          </div>
        </div>

        {currentFolder && (
          <div className="px-5 py-2 bg-slate-50 border-b border-slate-200 flex items-center gap-2 text-xs">
            <button
              type="button"
              onClick={() => setCurrentFolder('')}
              className="text-blue-600 hover:underline font-medium"
            >
              {t('explore.root')}
            </button>
            {currentFolder
              .split('/')
              .filter(Boolean)
              .map((seg, idx, arr) => {
                const target = '/' + arr.slice(0, idx + 1).join('/');
                return (
                  <span key={target} className="inline-flex items-center gap-2">
                    <span className="text-slate-400">/</span>
                    <button
                      type="button"
                      onClick={() => setCurrentFolder(target)}
                      className={
                        idx === arr.length - 1
                          ? 'text-slate-900 font-medium'
                          : 'text-blue-600 hover:underline'
                      }
                    >
                      {seg}
                    </button>
                  </span>
                );
              })}
          </div>
        )}

        <div className={folderTree.length > 0 ? 'grid grid-cols-1 md:grid-cols-[210px_1fr]' : ''}>
          {folderTree.length > 0 && (
            <aside className="border-b md:border-b-0 md:border-r border-slate-100 bg-slate-50/40 p-3 space-y-1">
              <div className="px-2 py-1 text-[11px] font-semibold text-slate-500">{t('explore.folderTree')}</div>
              <button
                type="button"
                onClick={() => setCurrentFolder('')}
                className={`w-full flex items-center justify-between px-2 py-1.5 text-xs rounded transition-colors ${
                  currentFolder === '' ? 'bg-blue-50 text-blue-800 font-medium' : 'text-slate-700 hover:bg-slate-100'
                }`}
              >
                <span className="inline-flex items-center gap-1.5 truncate">
                  <FolderOpen className="w-3.5 h-3.5 shrink-0" />
                  <span>{t('explore.rootPath')}</span>
                </span>
                <span className="font-mono tabular-nums text-[11px] text-slate-500">
                  {folderCounts.get('')?.total ?? 0}
                </span>
              </button>
              {folderTree.map((dir) => {
                const counts = folderCounts.get(dir.path);
                const isActive = currentFolder === dir.path;
                return (
                  <button
                    key={dir.path}
                    type="button"
                    onClick={() => setCurrentFolder(dir.path)}
                    style={{paddingLeft: `${Math.min(dir.depth, 4) * 10 + 8}px`}}
                    className={`w-full flex items-center justify-between pr-2 py-1.5 text-xs rounded transition-colors ${
                      isActive ? 'bg-blue-50 text-blue-800 font-medium' : 'text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 truncate">
                      <Folder className="w-3.5 h-3.5 shrink-0 text-slate-400" />
                      <span className="truncate">{dir.name}</span>
                    </span>
                    {counts && (
                      <span className="font-mono tabular-nums text-[11px] text-slate-500 shrink-0 ml-1">
                        {counts.total}
                        {counts.deleted > 0 ? t('explore.deletedMark', {count: counts.deleted}) : ''}
                      </span>
                    )}
                  </button>
                );
              })}
            </aside>
          )}

          <div className="min-w-0">
        {filteredFiles.length === 0 ? (
          <div className="px-5 py-8 text-center text-sm text-slate-500">
            {t('explore.noEntries')}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500">
                <tr>
                  <th className="py-2.5 pl-5 pr-2 w-8">
                    <input
                      type="checkbox"
                      aria-label={t('explore.selectAll')}
                      checked={
                        recoverableFilteredIds.length > 0 &&
                        recoverableFilteredIds.every((id) => selectedIds.has(id))
                      }
                      onChange={toggleSelectAllVisible}
                      className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                    />
                  </th>
                  <th className="py-2.5 px-3 font-medium">{t('explore.thPath')}</th>
                  <th className="py-2.5 px-4 font-medium">{t('triage.status')}</th>
                  <th className="py-2.5 px-4 font-medium">{t('explore.thRecord')}</th>
                  <th className="py-2.5 px-4 font-medium text-right">{t('carve.thSize')}</th>
                  <th className="py-2.5 px-4 font-medium">{t('explore.thConfidence')}</th>
                  <th className="py-2.5 px-5 font-medium text-right">{t('carve.thActions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredFiles.map((f) => {
                  const canExtract =
                    !f.isDirectory &&
                    f.id !== undefined &&
                    f.recoveryConfidence !== 'NULA' &&
                    (f.isResident || f.dataRuns.length > 0);
                  const confColor =
                    f.recoveryConfidence === 'ALTA'
                      ? 'text-emerald-700'
                      : f.recoveryConfidence === 'MEDIA'
                        ? 'text-amber-700'
                        : 'text-rose-700';

                  return (
                    <tr key={`${f.partitionIndex}-${f.recordId}-${f.fullPath}`} className="hover:bg-slate-50/70">
                      <td className="py-2.5 pl-5 pr-2">
                        {canExtract && f.id !== undefined ? (
                          <input
                            type="checkbox"
                            aria-label={t('carve.selectFile', {name: f.name})}
                            checked={selectedIds.has(f.id)}
                            onChange={() => toggleSelectId(f.id as number)}
                            className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                          />
                        ) : null}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-2">
                          {f.isDirectory ? (
                            <Folder className="w-4 h-4 text-slate-400 shrink-0" />
                          ) : (
                            <FileText className="w-4 h-4 text-slate-400 shrink-0" />
                          )}
                          <div className="min-w-0">
                            {f.isDirectory ? (
                              <button
                                type="button"
                                onClick={() => setCurrentFolder(f.fullPath)}
                                className="font-medium text-blue-700 hover:underline truncate max-w-md text-left"
                                title={t('explore.enterFolder', {path: f.fullPath})}
                              >
                                {f.fullPath}
                              </button>
                            ) : (
                              <div className="font-medium text-slate-900 truncate max-w-md" title={f.fullPath}>
                                {f.fullPath}
                              </div>
                            )}
                            <div className="text-xs text-slate-500">
                              {f.filesystemType}
                              {!f.isDirectory && f.category ? ` · ${t(CATEGORY_LABELS[f.category])}` : ''} ·{' '}
                              {t('explore.modified', {date: formatIsoShort(f.modifiedUtc)})}
                            </div>
                            {f.detectedSignatureMismatch && (
                              <div className="text-xs text-amber-800 mt-0.5 font-medium">
                                ▲ {f.detectedSignatureMismatch}
                              </div>
                            )}
                            {f.warnings.length > 0 && (
                              <div className="text-xs text-rose-700 mt-0.5">{f.warnings[0]}</div>
                            )}
                          </div>
                        </div>
                      </td>
                      <td className="py-2.5 px-4">
                        <span className={`text-xs font-medium ${f.isDeleted ? 'text-amber-700' : 'text-slate-700'}`}>
                          {f.isDeleted ? t('explore.deletedFlag') : t('explore.activeFlag')}
                        </span>
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-xs text-slate-600">
                        {f.recordId}
                        {f.isResident ? t('explore.residentSuffix') : ''}
                      </td>
                      <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-900">
                        {f.isDirectory ? '—' : formatBytes(f.sizeBytes)}
                      </td>
                      <td className="py-2.5 px-4">
                        <div className={`text-xs font-medium ${confColor}`}>{f.recoveryConfidence}</div>
                        <div className="text-xs text-slate-500 max-w-xs truncate" title={f.confidenceReason}>
                          {f.confidenceReason}
                        </div>
                      </td>
                      <td className="py-2.5 px-5 text-right">
                        {canExtract ? (
                          <div className="inline-flex items-center gap-2">
                            <button
                              type="button"
                              onClick={(event) => handleOpenPreview(f, event.currentTarget)}
                              className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded-md transition-colors whitespace-nowrap shrink-0"
                            >
                              <Eye className="w-3.5 h-3.5" />
                              <span>{t('explore.preview')}</span>
                            </button>
                            <button
                              type="button"
                              disabled={recoveringId === f.id}
                              onClick={() => handleRecoverClick(f.id)}
                              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-md transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
                            >
                              <Download className="w-3.5 h-3.5" />
                              <span>{recoveringId === f.id ? t('explore.extracting') : t('explore.recover')}</span>
                            </button>
                          </div>
                        ) : (
                          <span className="text-xs text-slate-400">
                            {f.isDirectory ? t('explore.directory') : t('explore.noBlocks')}
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
          </div>
        </div>
      </div>

      {/* Read-Only File Preview & Data-Run Extent Inspector */}
      {previewTarget && (
        <div
          ref={previewPanelRef}
          tabIndex={-1}
          role="region"
          aria-label={t('carve.previewAria', {name: previewTarget.fullPath})}
          onKeyDown={(event) => {
            if (event.key === 'Escape') {
              event.stopPropagation();
              closePreview();
            }
          }}
          className="bg-white border border-slate-200 rounded-lg overflow-hidden focus:outline-none focus-visible:ring-2 focus-visible:ring-blue-500"
        >
          <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between gap-4">
            <div>
              <div className="text-xs text-slate-500">
                {t('explore.previewKicker', {
                  record: previewTarget.recordId,
                  fs: previewTarget.filesystemType,
                })}
              </div>
              <h3 className="text-sm font-semibold text-slate-900 mt-0.5">{previewTarget.fullPath}</h3>
            </div>
            <button
              type="button"
              onClick={closePreview}
              aria-label={t('explore.closePreview')}
              className="text-slate-400 hover:text-slate-700 p-1"
            >
              <X className="w-4 h-4" />
            </button>
          </div>

          <div className="p-5 space-y-4">
            <div className="text-xs text-slate-600 flex flex-wrap items-center gap-3 font-mono tabular-nums">
              <span>{t('explore.size', {size: formatBytes(previewTarget.sizeBytes)})}</span>
              <span aria-hidden="true">·</span>
              <span>
                {t('explore.allocation')}{' '}
                {previewTarget.isResident
                  ? t('explore.resident')
                  : t('explore.extents', {count: previewTarget.dataRuns.length})}
              </span>
              {previewData && (
                <>
                  <span aria-hidden="true">·</span>
                  <span>{t('explore.shaShort', {hash: previewData.sha256.slice(0, 20)})}</span>
                </>
              )}
            </div>

            {previewTarget.dataRuns.length > 0 && (
              <div className="text-xs font-mono tabular-nums bg-slate-50 border border-slate-200 rounded-md p-3 space-y-1.5">
                <div className="font-sans font-medium text-slate-700 mb-1">{t('explore.dataRuns')}</div>
                {previewTarget.dataRuns.map((run, idx) => {
                  const runLba = Math.floor(run.byteOffset / 512);
                  return (
                    <div key={idx} className="flex flex-wrap items-center justify-between gap-2 text-slate-600">
                      <span>
                        {t('explore.extent', {
                          idx: idx + 1,
                          lcn: run.lcn,
                          count: run.clusterCount,
                          offset: run.byteOffset.toString(16).toUpperCase(),
                          bytes: run.byteLength,
                        })}
                      </span>
                      <button
                        type="button"
                        onClick={() => {
                          void handleOpenLba(runLba);
                          document.getElementById('hex-inspector')?.scrollIntoView({behavior: 'smooth', block: 'nearest'});
                        }}
                        className="font-sans text-xs font-medium text-blue-600 hover:text-blue-800 whitespace-nowrap"
                      >
                        {t('explore.viewSectorHex', {lba: runLba})}
                      </button>
                    </div>
                  );
                })}
              </div>
            )}

            {loadingPreview ? (
              <div className="text-sm text-slate-500">{t('explore.loadingPreview')}</div>
            ) : previewData ? (
              <div className="space-y-3">
                {previewData.isLikelyText && previewData.textPreview && (
                  <div>
                    <div className="text-xs font-medium text-slate-700 mb-1.5">{t('explore.utf8')}</div>
                    <pre className="bg-slate-50 border border-slate-200 rounded-md p-3.5 text-xs font-mono text-slate-800 whitespace-pre-wrap max-h-60 overflow-y-auto">
                      {previewData.textPreview}
                    </pre>
                  </div>
                )}

                <div>
                  <div className="text-xs font-medium text-slate-700 mb-1.5">
                    {t('explore.firstBytes', {count: Math.min(512, previewData.bytesRead)})}
                  </div>
                  <div className="bg-slate-950 text-slate-200 rounded-md p-3.5 overflow-x-auto font-mono text-xs leading-5 tabular-nums max-h-56 overflow-y-auto">
                    {previewData.hexLines.map((line) => (
                      <div key={line.offsetHex} className="whitespace-pre">
                        <span className="text-slate-500">{line.offsetHex}</span>
                        {'  '}
                        <span>{line.bytesHex}</span>
                        {'  '}
                        <span className="text-emerald-400">{line.ascii}</span>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}

      {/* Exported Files to Separate Destination */}
      {exportsList.length > 0 && (
        <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
          <div className="px-5 py-3.5 border-b border-slate-100">
            <h3 className="text-sm font-semibold text-slate-900">
              {t('explore.exportsTitle')}
            </h3>
            <p className="text-xs text-slate-500 mt-0.5">
              {t('explore.exportsSubtitle')}
            </p>
          </div>
          <div className="divide-y divide-slate-100">
            {exportsList.map((ex) => (
              <div key={ex.id ?? ex.sha256} className="px-5 py-3 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="text-sm font-medium text-slate-900">{ex.fileName}</div>
                  <div className="text-xs text-slate-500 font-mono tabular-nums mt-0.5 flex flex-wrap items-center gap-2">
                    <span>{formatBytes(ex.bytesWritten)}</span>
                    <span aria-hidden="true">·</span>
                    <span>{t('explore.shaShort', {hash: ex.sha256.slice(0, 24)})}</span>
                    <button
                      type="button"
                      onClick={() => void copySha256(ex.sha256)}
                      className="font-sans text-blue-600 hover:underline"
                    >
                      {copiedSha === ex.sha256 ? t('explore.copied') : t('explore.copyHash')}
                    </button>
                  </div>
                </div>
                <a
                  href={withToken(ex.downloadUrl)}
                  download={ex.fileName.split(' ')[0]}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{t('explore.downloadRecovered')}</span>
                </a>
              </div>
            ))}
          </div>
        </div>
      )}
        </>
      )}

      {/* Raw Sector Hex Inspector (Always anchored below active tab for instant LBA inspection) */}
      <div id="hex-inspector" className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <HardDrive className="w-4 h-4 text-slate-500" />
            <h3 className="text-sm font-semibold text-slate-900">{t('explore.hexTitle')}</h3>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => handleOpenLba(0)}
              className="px-2.5 py-1 text-xs font-mono text-slate-700 bg-slate-100 hover:bg-slate-200 rounded"
            >
              LBA 0 · MBR
            </button>
            <button
              type="button"
              onClick={() => handleOpenLba(1)}
              className="px-2.5 py-1 text-xs font-mono text-slate-700 bg-slate-100 hover:bg-slate-200 rounded"
            >
              LBA 1 · GPT
            </button>
            {partitions.slice(0, 3).map((p) => (
              <button
                key={p.partitionIndex}
                type="button"
                onClick={() => handleOpenLba(p.startLba)}
                className="px-2.5 py-1 text-xs font-mono text-slate-700 bg-slate-100 hover:bg-slate-200 rounded"
              >
                {t('explore.hexVbr', {lba: p.startLba, idx: p.partitionIndex})}
              </button>
            ))}
            <form
              onSubmit={(e) => {
                e.preventDefault();
                handleOpenLba(Math.max(0, Math.min(safeTotalSectors - 1, parseInt(hexLbaInput || '0', 10) || 0)));
              }}
              className="flex items-center gap-2"
            >
              <button
                type="button"
                disabled={loadingHex || (hexDump?.lba ?? 0) <= 0}
                onClick={() => handleOpenLba(Math.max(0, (hexDump?.lba ?? 0) - 1))}
                className="px-2 py-1 text-xs font-mono text-slate-700 bg-slate-100 hover:bg-slate-200 rounded disabled:opacity-40"
                title={t('explore.prevSector')}
              >
                ‹ -1
              </button>
              <label htmlFor="lba-input" className="text-xs text-slate-600">
                LBA:
              </label>
              <input
                id="lba-input"
                type="number"
                min={0}
                max={safeTotalSectors - 1}
                value={hexLbaInput}
                onChange={(e) => setHexLbaInput(e.target.value)}
                className="w-24 px-2.5 py-1 text-xs font-mono tabular-nums border border-slate-300 rounded-md"
              />
              <button
                type="button"
                disabled={loadingHex || (hexDump ? hexDump.lba >= safeTotalSectors - 1 : false)}
                onClick={() => handleOpenLba(Math.min(safeTotalSectors - 1, (hexDump?.lba ?? 0) + 1))}
                className="px-2 py-1 text-xs font-mono text-slate-700 bg-slate-100 hover:bg-slate-200 rounded disabled:opacity-40"
                title={t('explore.nextSector')}
              >
                +1 ›
              </button>
              <button
                type="submit"
                disabled={loadingHex}
                className="px-3 py-1 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md transition-colors whitespace-nowrap"
              >
                {loadingHex ? t('explore.reading') : t('explore.readSector')}
              </button>
            </form>
          </div>
        </div>

        {hexDump ? (
          <div className="p-5 space-y-3">
            <div className="text-xs text-slate-600 flex flex-wrap items-center gap-2 font-mono tabular-nums">
              <span>LBA {hexDump.lba}</span>
              <span aria-hidden="true">·</span>
              <span>Offset 0x{hexDump.byteOffset.toString(16).toUpperCase()}</span>
              <span aria-hidden="true">·</span>
              <span>{t('explore.bytesRead', {count: hexDump.bytesRead})}</span>
              {hexDump.detectedSignatures.length > 0 && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="text-blue-700 font-medium">
                    {t('explore.signatures', {list: hexDump.detectedSignatures.join(', ')})}
                  </span>
                </>
              )}
            </div>
            <div className="bg-slate-950 text-slate-200 rounded-md p-4 overflow-x-auto font-mono text-xs leading-5 tabular-nums max-h-80 overflow-y-auto">
              {hexDump.hexLines.map((line) => (
                <div key={line.offsetHex} className="whitespace-pre">
                  <span className="text-slate-500">{line.offsetHex}</span>
                  {'  '}
                  <span>{line.bytesHex}</span>
                  {'  '}
                  <span className="text-emerald-400">{line.ascii}</span>
                </div>
              ))}
            </div>
          </div>
        ) : (
          <div className="px-5 py-4 text-xs text-slate-500">
            {t('explore.hexEmpty')}
          </div>
        )}
      </div>
    </div>
  );
}
