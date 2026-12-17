import {Check, Copy, Download, Eye, FileSearch, Package, X} from 'lucide-react';
import {useEffect, useMemo, useRef, useState, type ReactNode} from 'react';
import {withToken} from '../security.ts';
import {t} from '../i18n.ts';
import {
  type CarvedFileEntry,
  type CarvedSignatureType,
  type DiskDevice,
  type DiskImageRecord,
  formatBytes,
  type TriageReport,
} from '../types.ts';

interface CarvingViewProps {
  sessionId: string;
  device: DiskDevice;
  triage: TriageReport;
  diskImage: DiskImageRecord | null;
  carvedFiles: CarvedFileEntry[];
  busy: boolean;
  onRunCarving: (opts: {signatures: CarvedSignatureType[]; preferCloneImage: boolean}) => Promise<void>;
  onJumpToHex: (lba: number) => void;
  onNotify: (msg: string) => void;
  onError: (msg: string) => void;
  stageNav?: ReactNode;
}

const ALL_SIGNATURES: Array<{id: CarvedSignatureType; label: string}> = [
  {id: 'PNG', label: 'PNG'},
  {id: 'JPEG', label: 'JPEG'},
  {id: 'GIF', label: 'GIF'},
  {id: 'PDF', label: 'PDF'},
  {id: 'DOCX', label: 'DOCX'},
  {id: 'XLSX', label: 'XLSX'},
  {id: 'PPTX', label: 'PPTX'},
  {id: 'ZIP', label: 'ZIP'},
  {id: 'SQLITE', label: 'SQLite'},
  {id: 'WAV', label: 'WAV'},
  {id: 'AVI', label: 'AVI'},
  {id: 'MP4', label: 'MP4'},
  {id: 'HEIC', label: 'HEIC/HEIF'},
  {id: 'AVIF', label: 'AVIF'},
  {id: 'MP3', label: 'MP3'},
  {id: 'EXE', label: 'EXE/PE'},
  {id: 'ELF', label: 'ELF'},
];

const BASIC_SIGNATURES: CarvedSignatureType[] = ['PNG', 'JPEG', 'PDF', 'ZIP', 'DOCX', 'XLSX', 'SQLITE'];
const MEDIA_SIGNATURES: CarvedSignatureType[] = ['PNG', 'JPEG', 'GIF', 'HEIC', 'AVIF', 'WAV', 'AVI', 'MP4', 'MP3'];

export function CarvingView({
  sessionId,
  device,
  triage,
  diskImage,
  carvedFiles,
  busy,
  onRunCarving,
  onJumpToHex,
  onNotify,
  onError,
  stageNav,
}: CarvingViewProps) {
  const [selectedSigs, setSelectedSigs] = useState<CarvedSignatureType[]>(
    ALL_SIGNATURES.map((s) => s.id),
  );
  const [preferCloneImage, setPreferCloneImage] = useState(true);
  const [sigFilter, setSigFilter] = useState<'ALL' | CarvedSignatureType>('ALL');
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [copiedId, setCopiedId] = useState<number | null>(null);
  const [exportingZip, setExportingZip] = useState(false);
  const [previewItem, setPreviewItem] = useState<CarvedFileEntry | null>(null);
  const previewPanelRef = useRef<HTMLDivElement | null>(null);
  const previewTriggerRef = useRef<HTMLElement | null>(null);

  const closePreview = () => setPreviewItem(null);

  // Accesibilidad: el foco entra en el panel al abrirlo, vuelve al botón
  // «Ver» al cerrarlo y Escape también lo cierra.
  useEffect(() => {
    if (previewItem) {
      previewPanelRef.current?.focus();
    } else if (previewTriggerRef.current?.isConnected) {
      previewTriggerRef.current.focus();
    }
  }, [previewItem]);

  const isDirectBlocked = !diskImage && (triage.mechanicalSymptoms || !triage.allowDirectLogicalAnalysis);

  const toggleSig = (sig: CarvedSignatureType) => {
    setSelectedSigs((prev) =>
      prev.includes(sig) ? (prev.length > 1 ? prev.filter((s) => s !== sig) : prev) : [...prev, sig],
    );
  };

  const filteredFiles = useMemo(() => {
    if (sigFilter === 'ALL') return carvedFiles;
    return carvedFiles.filter((c) => c.signatureId === sigFilter);
  }, [carvedFiles, sigFilter]);

  const toggleSelectFile = (id?: number) => {
    if (id === undefined) return;
    setSelectedIds((prev) => (prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]));
  };

  const handleCopySha = async (id: number | undefined, sha: string) => {
    try {
      await navigator.clipboard.writeText(sha);
      if (id !== undefined) {
        setCopiedId(id);
        setTimeout(() => setCopiedId((cur) => (cur === id ? null : cur)), 1800);
      }
    } catch {
      // Clipboard fallback ignored cleanly
    }
  };

  const handleExportZip = async () => {
    setExportingZip(true);
    try {
      const res = await fetch(`/api/sessions/${encodeURIComponent(sessionId)}/carve-zip`, {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({
          carvedIds: selectedIds.length > 0 ? selectedIds : undefined,
        }),
      });
      const data = (await res.json()) as {
        fileName?: string;
        bytesWritten?: number;
        downloadUrl?: string;
        error?: string;
      };
      if (!res.ok || !data.downloadUrl) {
        throw new Error(data.error ?? t('carve.zipError'));
      }
      const link = document.createElement('a');
      const zipName = data.fileName ?? `carving_nivel4_${sessionId}.zip`;
      link.href = withToken(data.downloadUrl);
      link.download = zipName;
      document.body.appendChild(link);
      link.click();
      document.body.removeChild(link);
      onNotify(t('carve.zipOk', {name: zipName}));
    } catch (err) {
      onError(err instanceof Error ? err.message : t('carve.zipExportError'));
    } finally {
      setExportingZip(false);
    }
  };

  return (
    <div className="space-y-5">
      {stageNav}

      {/* Header & Carving Config */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 flex flex-wrap items-center gap-2">
              <span>{t('carve.kicker')}</span>
              <span aria-hidden="true">·</span>
              <span>
                {t('carve.activeSource')}{' '}
                <strong className="text-slate-800">
                  {diskImage && preferCloneImage
                    ? t('carve.cloneSource', {
                        mode:
                          diskImage.mode === 'LEVEL_3_DEEP'
                            ? t('carve.modeN3')
                            : t('carve.modeN2'),
                      })
                    : t('carve.sourceDevice', {name: device.displayName})}
                </strong>
              </span>
            </div>
            <h2 className="text-xl font-semibold text-slate-900 mt-1">
              {t('carve.title')}
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              {t('carve.body')}
            </p>
          </div>

          <button
            type="button"
            disabled={busy || isDirectBlocked}
            onClick={() => {
              setSelectedIds([]);
              setPreviewItem(null);
              void onRunCarving({signatures: selectedSigs, preferCloneImage});
            }}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:bg-slate-200 disabled:text-slate-500 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileSearch className="w-4 h-4" />
            <span>{busy ? t('carve.scanning') : t('carve.run')}</span>
          </button>
        </div>

        <div className="pt-3 border-t border-slate-100 space-y-3 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-medium text-slate-500">{t('carve.sigSet', {count: selectedSigs.length})}</span>
              <button
                type="button"
                onClick={() => setSelectedSigs(ALL_SIGNATURES.map((s) => s.id))}
                className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded cursor-pointer"
              >
                {t('carve.all')}
              </button>
              <button
                type="button"
                onClick={() => setSelectedSigs(BASIC_SIGNATURES)}
                className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded cursor-pointer"
              >
                {t('carve.docsDb')}
              </button>
              <button
                type="button"
                onClick={() => setSelectedSigs(MEDIA_SIGNATURES)}
                className="px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded cursor-pointer"
              >
                {t('carve.media')}
              </button>
            </div>

            {diskImage ? (
              <label className="inline-flex items-center gap-1.5 text-slate-700 cursor-pointer">
                <input
                  type="checkbox"
                  checked={preferCloneImage}
                  onChange={(e) => setPreferCloneImage(e.target.checked)}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                />
                <span>{t('carve.preferClone')}</span>
              </label>
            ) : (
              <span className="text-slate-500">
                {t('carve.noClonePrefix')}<span className="font-mono">O_RDONLY</span>{t('carve.noCloneSuffix')}
              </span>
            )}
          </div>

          <div className="grid grid-cols-3 sm:grid-cols-5 md:grid-cols-8 gap-2 text-slate-700">
            {ALL_SIGNATURES.map((sig) => (
              <label key={sig.id} className="inline-flex items-center gap-1.5 cursor-pointer font-mono">
                <input
                  type="checkbox"
                  checked={selectedSigs.includes(sig.id)}
                  onChange={() => toggleSig(sig.id)}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                />
                <span>{sig.label}</span>
              </label>
            ))}
          </div>
        </div>
      </div>

      {/* Results Table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-3">
            <h3 className="text-sm font-semibold text-slate-900">{t('carve.resultsTitle')}</h3>
            <span className="text-xs font-mono tabular-nums text-slate-500">
              {t('carve.resultsCount', {count: filteredFiles.length})}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-3">
            <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 rounded-md">
              <button
                type="button"
                onClick={() => setSigFilter('ALL')}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                  sigFilter === 'ALL' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {t('imaging.filterAll', {count: carvedFiles.length})}
              </button>
              {ALL_SIGNATURES.map((sig) => {
                const count = carvedFiles.filter((f) => f.signatureId === sig.id).length;
                if (count === 0) return null;
                return (
                  <button
                    key={sig.id}
                    type="button"
                    onClick={() => setSigFilter(sig.id)}
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                      sigFilter === sig.id ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {sig.id} ({count})
                  </button>
                );
              })}
            </div>

            {carvedFiles.length > 0 && (
              <button
                type="button"
                disabled={exportingZip}
                onClick={handleExportZip}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0 disabled:opacity-50 cursor-pointer"
              >
                <Package className="w-3.5 h-3.5" />
                <span>
                  {exportingZip
                    ? t('carve.packaging')
                    : selectedIds.length > 0
                      ? t('carve.exportSelection', {count: selectedIds.length})
                      : t('carve.exportAll')}
                </span>
              </button>
            )}
          </div>
        </div>

        {filteredFiles.length === 0 ? (
          <div className="p-8 text-center text-sm text-slate-500">
            {carvedFiles.length === 0
              ? t('carve.emptyRun')
              : t('carve.emptyFilter')}
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-xs text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
                <tr>
                  <th className="py-2.5 px-4 w-8">
                    <span className="sr-only">{t('carve.select')}</span>
                  </th>
                  <th className="py-2.5 px-4 font-medium">{t('carve.thFile')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('carve.thSignature')}</th>
                  <th className="py-2.5 px-3 font-medium text-right">{t('imaging.thStart')}</th>
                  <th className="py-2.5 px-3 font-medium text-right">{t('carve.thSize')}</th>
                  <th className="py-2.5 px-3 font-medium">{t('carve.thStructure')}</th>
                  <th className="py-2.5 px-3 font-medium">SHA-256</th>
                  <th className="py-2.5 px-5 font-medium text-right">{t('carve.thActions')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {filteredFiles.map((item, idx) => {
                  const rowId = item.id ?? idx;
                  const checked = item.id !== undefined && selectedIds.includes(item.id);
                  return (
                    <tr key={rowId} className="hover:bg-slate-50/70">
                      <td className="py-2.5 px-4">
                        {item.id !== undefined && (
                          <input
                            type="checkbox"
                            checked={checked}
                            onChange={() => toggleSelectFile(item.id)}
                            aria-label={t('carve.selectFile', {name: item.fileName})}
                            className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                          />
                        )}
                      </td>
                      <td className="py-2.5 px-4">
                        <div className="font-medium text-slate-900 font-mono">{item.fileName}</div>
                        <div className="text-[11px] font-mono text-slate-400 truncate max-w-xs">
                          {t('carve.header', {hex: item.headerPreviewHex})}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono font-semibold text-slate-800">{item.signatureId}</td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums">
                        <button
                          type="button"
                          onClick={() => onJumpToHex(item.startLba)}
                          className="text-blue-600 hover:underline cursor-pointer"
                          title={t('carve.openLbaTitle')}
                        >
                          {item.startLba}
                        </button>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-700">
                        {formatBytes(item.sizeBytes)}
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-slate-900 font-medium">
                          {item.confidence} · {item.hasValidFooter ? t('carve.footerValid') : t('carve.partial')}
                        </div>
                        <div className="text-[11px] text-slate-500">
                          {item.sourceKind === 'CLONE_IMAGE' ? t('carve.fromClone') : t('carve.readOnlySource')}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono tabular-nums text-slate-600">
                        <div className="flex items-center gap-1.5">
                          <span>{item.sha256.slice(0, 12)}...</span>
                          <button
                            type="button"
                            onClick={() => handleCopySha(rowId, item.sha256)}
                            className="text-slate-400 hover:text-slate-800 cursor-pointer"
                            title={t('carve.copySha')}
                          >
                            {copiedId === rowId ? (
                              <Check className="w-3.5 h-3.5 text-emerald-600" />
                            ) : (
                              <Copy className="w-3.5 h-3.5" />
                            )}
                          </button>
                        </div>
                      </td>
                      <td className="py-2.5 px-5 text-right">
                        <div className="inline-flex items-center gap-2">
                          {(item.signatureId === 'PNG' ||
                            item.signatureId === 'JPEG' ||
                            item.signatureId === 'GIF' ||
                            item.signatureId === 'AVIF') && (
                            <button
                              type="button"
                              onClick={(event) => {
                                previewTriggerRef.current = event.currentTarget;
                                setPreviewItem(item);
                              }}
                              className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-slate-700 bg-slate-100 hover:bg-slate-200 rounded whitespace-nowrap cursor-pointer"
                            >
                              <Eye className="w-3 h-3" />
                              <span>{t('carve.view')}</span>
                            </button>
                          )}
                          <a
                            href={withToken(item.downloadUrl)}
                            download={item.fileName}
                            className="inline-flex items-center gap-1 px-2.5 py-1 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded whitespace-nowrap"
                          >
                            <Download className="w-3 h-3" />
                            <span>{t('carve.download')}</span>
                          </a>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {previewItem && (
        <div
          ref={previewPanelRef}
          tabIndex={-1}
          role="region"
          aria-label={t('carve.previewAria', {name: previewItem.fileName})}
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
              <div className="text-xs text-slate-500 font-mono tabular-nums">
                {t('carve.previewKicker', {
                  sig: previewItem.signatureId,
                  lba: previewItem.startLba,
                  size: formatBytes(previewItem.sizeBytes),
                })}
              </div>
              <h3 className="text-sm font-semibold text-slate-900 mt-0.5 font-mono">{previewItem.fileName}</h3>
            </div>
            <button
              type="button"
              onClick={closePreview}
              aria-label={t('carve.closePreview')}
              className="text-slate-400 hover:text-slate-700 p-1 cursor-pointer"
            >
              <X className="w-4 h-4" />
            </button>
          </div>
          <div className="p-5 bg-slate-50 flex flex-col sm:flex-row items-start sm:items-center gap-5">
            <img
              src={withToken(`${previewItem.downloadUrl}?inline=1`)}
              alt={previewItem.fileName}
              className="max-h-56 max-w-full rounded border border-slate-200 bg-white object-contain"
            />
            <div className="space-y-2 text-xs text-slate-600 font-mono">
              <div>
                <span className="text-slate-500">{t('carve.shaLabel')} </span>
                <span className="text-slate-900 break-all">{previewItem.sha256}</span>
              </div>
              <div>
                <span className="text-slate-500">{t('carve.headerLabel')} </span>
                <span className="text-slate-800">{previewItem.headerPreviewHex}</span>
              </div>
              <div>
                <span className="text-slate-500">{t('carve.footerLabel')} </span>
                <span className="text-emerald-700">{previewItem.hasValidFooter ? t('carve.footerIntact') : t('carve.partial')}</span>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
