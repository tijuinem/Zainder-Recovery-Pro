import {ArrowRight, Download, HardDriveDownload, Lock, RotateCcw, ShieldAlert} from 'lucide-react';
import {useMemo, useState, type ReactNode} from 'react';
import {t} from '../i18n.ts';
import {
  type DiskDevice,
  type DiskImageRecord,
  formatBytes,
  formatIsoShort,
  type IntegrityVerification,
  type SectorMapRun,
  type TriageReport,
} from '../types.ts';

interface ImagingViewProps {
  device: DiskDevice;
  triage: TriageReport;
  diskImage: DiskImageRecord | null;
  integrityVerification: IntegrityVerification | null;
  busy: boolean;
  onRunFastImage: (blockSizeSectors: number) => Promise<void>;
  onRunDeepImage: (opts: {maxRetries: number; splitPass: boolean; reversePass: boolean}) => Promise<void>;
  onJumpToHex: (lba: number) => void;
  onSkipToExplorer: () => void;
  onContinueToCarving: () => void;
  onGoToLabReferral: () => void;
  stageNav?: ReactNode;
}

export function ImagingView({
  device,
  triage,
  diskImage,
  integrityVerification,
  busy,
  onRunFastImage,
  onRunDeepImage,
  onJumpToHex,
  onSkipToExplorer,
  onContinueToCarving,
  onGoToLabReferral,
  stageNav,
}: ImagingViewProps) {
  const [blockSizeSectors, setBlockSizeSectors] = useState(64);
  const [maxRetries, setMaxRetries] = useState(3);
  const [splitPass, setSplitPass] = useState(true);
  const [reversePass, setReversePass] = useState(true);
  const [selectedRunIdx, setSelectedRunIdx] = useState<number | null>(null);
  const [runFilter, setRunFilter] = useState<'all' | 'issues'>('all');

  const isHardwareBlocked = triage.mechanicalSymptoms || !triage.allowDirectLogicalAnalysis;

  // El motor solo calcula SHA-256 de los primeros 64 MiB en orígenes grandes.
  // La UI debe decirlo: no es una comparación del clon completo.
  const baselineHashLimit = 64 * 1024 * 1024;
  const isPartialHash = diskImage
    ? diskImage.totalSectors * diskImage.sectorSize > baselineHashLimit
    : false;

  // Divide total disk into 96 visual cells summarizing underlying SectorMapRuns
  const bitmapCells = useMemo(() => {
    if (!diskImage || diskImage.totalSectors <= 0) return [];
    const cellCount = 96;
    const total = diskImage.totalSectors;
    const cells: Array<{
      idx: number;
      startLba: number;
      endLba: number;
      status: 'RECOVERED' | 'PENDING' | 'BAD_SECTOR' | 'TRIM_ZERO';
    }> = [];

    for (let i = 0; i < cellCount; i++) {
      const startLba = Math.floor((i * total) / cellCount);
      const endLba = Math.max(startLba, Math.floor(((i + 1) * total) / cellCount) - 1);
      let cellStatus: 'RECOVERED' | 'PENDING' | 'BAD_SECTOR' | 'TRIM_ZERO' = 'RECOVERED';
      let sawNonZero = false;

      for (const r of diskImage.runs) {
        const rEnd = r.startLba + r.sectorCount - 1;
        if (startLba <= rEnd && endLba >= r.startLba) {
          if (r.status === 'BAD_SECTOR') {
            cellStatus = 'BAD_SECTOR';
            break;
          }
          if (r.status === 'PENDING') {
            cellStatus = 'PENDING';
          } else if (r.status === 'RECOVERED') {
            sawNonZero = true;
          } else if (r.status === 'TRIM_ZERO' && !sawNonZero && cellStatus !== 'PENDING') {
            cellStatus = 'TRIM_ZERO';
          }
        }
      }
      cells.push({idx: i, startLba, endLba, status: cellStatus});
    }
    return cells;
  }, [diskImage]);

  const displayedRuns: SectorMapRun[] = useMemo(() => {
    if (!diskImage) return [];
    if (runFilter === 'issues') {
      return diskImage.runs.filter((r) => r.status === 'PENDING' || r.status === 'BAD_SECTOR');
    }
    return diskImage.runs;
  }, [diskImage, runFilter]);

  const activeCell =
    selectedRunIdx !== null && bitmapCells[selectedRunIdx] ? bitmapCells[selectedRunIdx] : null;

  const recoveredTotal = diskImage
    ? diskImage.recoveredSectors + diskImage.trimZeroSectors
    : 0;
  const recoveredPct =
    diskImage && diskImage.totalSectors > 0
      ? ((recoveredTotal / diskImage.totalSectors) * 100).toFixed(2)
      : '0.00';

  return (
    <div className="space-y-5">
      {stageNav}

      {/* Header strip */}
      <div className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 flex flex-wrap items-center gap-2">
              <span>{t('imaging.kicker')}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{t('select.sectors', {count: device.totalSectors, size: device.sectorSize})}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{formatBytes(device.capacityBytes)}</span>
            </div>
            <h2 className="text-xl font-semibold text-slate-900 mt-1">
              {t('imaging.title')}
            </h2>
            <p className="text-sm text-slate-600 mt-1">
              {t('imaging.subtitlePrefix')}<span className="font-mono">O_RDONLY</span>{t('imaging.subtitleSuffix')}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            {diskImage && (
              <>
                <a
                  href={diskImage.imageDownloadUrl}
                  download={diskImage.imageFileName}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{t('imaging.downloadImage')}</span>
                </a>
                <a
                  href={diskImage.mapDownloadUrl}
                  download={diskImage.mapFileName}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap shrink-0"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{t('imaging.downloadMap')}</span>
                </a>
              </>
            )}
            {!isHardwareBlocked && !diskImage && (
              <button
                type="button"
                onClick={onSkipToExplorer}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 hover:bg-slate-50 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>{t('imaging.skipToN1')}</span>
              </button>
            )}
            {!isHardwareBlocked && (
              <button
                type="button"
                onClick={onContinueToCarving}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-medium text-white bg-slate-900 hover:bg-slate-800 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>{diskImage ? t('imaging.goCarving') : t('triage.skipImage')}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>
      </div>

      {/* Hardware mechanical stop notice */}
      {isHardwareBlocked && (
        <div className="bg-rose-50/70 border border-rose-200 rounded-lg p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <ShieldAlert className="w-5 h-5 text-rose-700 mt-0.5 shrink-0" />
            <div>
              <h3 className="text-sm font-semibold text-rose-950">
                {t('imaging.blockedTitle')}
              </h3>
              <p className="text-sm text-rose-900 mt-1">
                {t('imaging.blockedBody')}
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onGoToLabReferral}
            className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium text-white bg-rose-700 hover:bg-rose-800 rounded-md whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Lock className="w-3.5 h-3.5" />
            <span>{t('imaging.goLab')}</span>
          </button>
        </div>
      )}

      {/* Split controls for Level 2 (Fast) and Level 3 (Deep Retry) */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 items-stretch">
        {/* Level 2 Control Panel */}
        <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono font-medium text-slate-500">{t('imaging.n2Kicker')}</span>
              <span className="text-xs text-slate-500">{t('imaging.n2Subtitle')}</span>
            </div>
            <h3 className="text-base font-semibold text-slate-900">
              {t('imaging.n2Title')}
            </h3>
            <p className="text-sm text-slate-600 leading-relaxed">
              {t('imaging.n2BodyPrefix')}<span className="font-mono">O_RDONLY</span>{t('imaging.n2BodySuffix')}
            </p>
            <div className="pt-1 flex items-center gap-3 text-xs text-slate-700">
              <label htmlFor="block-size-select" className="font-medium">
                {t('imaging.blockSize')}
              </label>
              <select
                id="block-size-select"
                value={blockSizeSectors}
                onChange={(e) => setBlockSizeSectors(Number(e.target.value))}
                disabled={busy || isHardwareBlocked}
                className="px-2.5 py-1.5 border border-slate-300 rounded-md bg-white font-mono tabular-nums text-xs"
              >
                <option value={16}>{t('imaging.opt16')}</option>
                <option value={64}>{t('imaging.opt64')}</option>
                <option value={128}>{t('imaging.opt128')}</option>
              </select>
            </div>
          </div>

          <button
            type="button"
            disabled={busy || isHardwareBlocked}
            onClick={() => onRunFastImage(blockSizeSectors)}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-blue-600 hover:bg-blue-700 disabled:bg-slate-200 disabled:text-slate-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <HardDriveDownload className="w-4 h-4" />
            <span>
              {busy ? t('imaging.processing') : diskImage ? t('imaging.regenerateN2') : t('imaging.runN2')}
            </span>
          </button>
        </div>

        {/* Level 3 Control Panel */}
        <div className="bg-white border border-slate-200 rounded-lg p-5 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between">
              <span className="text-xs font-mono font-medium text-slate-500">{t('imaging.n3Kicker')}</span>
              <span className="text-xs text-slate-500">{t('imaging.n3Subtitle')}</span>
            </div>
            <h3 className="text-base font-semibold text-slate-900">
              {t('imaging.n3Title')}
            </h3>
            <p className="text-sm text-slate-600 leading-relaxed">
              {t('imaging.n3Body')}
            </p>
            <div className="pt-1 flex flex-wrap items-center gap-4 text-xs text-slate-700">
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={splitPass}
                  onChange={(e) => setSplitPass(e.target.checked)}
                  disabled={busy || isHardwareBlocked}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                />
                <span>{t('imaging.splitPass')}</span>
              </label>
              <label className="inline-flex items-center gap-1.5 cursor-pointer">
                <input
                  type="checkbox"
                  checked={reversePass}
                  onChange={(e) => setReversePass(e.target.checked)}
                  disabled={busy || isHardwareBlocked}
                  className="h-3.5 w-3.5 rounded border-slate-300 text-blue-600"
                />
                <span>{t('imaging.reversePass')}</span>
              </label>
              <div className="inline-flex items-center gap-1.5">
                <span>{t('imaging.retries')}</span>
                <select
                  value={maxRetries}
                  onChange={(e) => setMaxRetries(Number(e.target.value))}
                  disabled={busy || isHardwareBlocked}
                  aria-label={t('imaging.retriesAria')}
                  className="px-2 py-1 border border-slate-300 rounded-md bg-white font-mono tabular-nums"
                >
                  <option value={1}>1x</option>
                  <option value={3}>3x</option>
                  <option value={5}>5x</option>
                </select>
              </div>
            </div>
          </div>

          <button
            type="button"
            disabled={busy || isHardwareBlocked}
            onClick={() => onRunDeepImage({maxRetries, splitPass, reversePass})}
            className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium text-white bg-slate-900 hover:bg-slate-800 disabled:bg-slate-200 disabled:text-slate-500 rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RotateCcw className="w-4 h-4" />
            <span>
              {busy ? t('imaging.refining') : t('imaging.runN3')}
            </span>
          </button>
        </div>
      </div>

      {/* Empty state if not yet imaged */}
      {!diskImage ? (
        <div className="bg-white border border-slate-200 rounded-lg p-6 text-center text-sm text-slate-500 space-y-2">
          <div>
            {t('imaging.emptyPrefix')}
            <strong className="text-slate-800">{t('imaging.emptyOptional')}</strong>
            {t('imaging.emptyMiddle1')}
            <strong className="text-slate-800">{t('imaging.emptyN23')}</strong>
            {t('imaging.emptyMiddle2')}
            <strong className="text-slate-800">{t('imaging.emptyN1')}</strong>
            {t('imaging.emptyMiddle3')}
            <strong className="text-slate-800">{t('imaging.emptyN4')}</strong>
            {t('imaging.emptySuffix')}
          </div>
        </div>
      ) : (
        <>
          {/* Sector stats & integrity verification */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">
                  {t('imaging.summary', {
                    mode:
                      diskImage.mode === 'LEVEL_3_DEEP'
                        ? t('imaging.modeN3')
                        : t('imaging.modeN2'),
                  })}
                </h3>
                <p className="text-xs text-slate-500 mt-0.5 font-mono">
                  {t('imaging.passes', {
                    passes: diskImage.passesCompleted.join(' → '),
                    date: formatIsoShort(diskImage.updatedAt),
                  })}
                </p>
              </div>
              <div
                role="status"
                aria-live="polite"
                className="text-xs font-mono tabular-nums text-slate-700"
              >
                {t('imaging.coveragePrefix')}<strong className="text-slate-900">{recoveredPct}%</strong>{t('imaging.coverageSuffix', {ms: diskImage.durationMs})}
              </div>
            </div>

            <div className="grid grid-cols-2 md:grid-cols-4 gap-4 pt-3 border-t border-slate-100 text-sm">
              <div>
                <div className="text-xs text-slate-500">{t('imaging.recovered')}</div>
                <div className="mt-0.5 font-mono tabular-nums font-semibold text-emerald-700">
                  {diskImage.recoveredSectors}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500">{t('imaging.pending')}</div>
                <div className="mt-0.5 font-mono tabular-nums font-semibold text-amber-700">
                  {diskImage.pendingSectors}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500">{t('imaging.bad')}</div>
                <div className="mt-0.5 font-mono tabular-nums font-semibold text-rose-700">
                  {diskImage.badSectors}
                </div>
              </div>
              <div>
                <div className="text-xs text-slate-500">{t('imaging.trimZero')}</div>
                <div className="mt-0.5 font-mono tabular-nums font-semibold text-slate-700">
                  {diskImage.trimZeroSectors}
                </div>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-100 grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono">
              <div>
                <span className="text-slate-500">
                  {t('imaging.sourceHash', {
                    partial: isPartialHash ? t('imaging.partialSuffix') : '',
                  })}{' '}
                </span>
                <span className="text-slate-800 break-all">{diskImage.sourceSha256}</span>
              </div>
              <div>
                <span className="text-slate-500">
                  {t('imaging.cloneHash', {
                    partial: isPartialHash ? t('imaging.partialSuffix') : '',
                  })}{' '}
                </span>
                <span className={diskImage.sha256Match ? 'text-emerald-700 break-all' : 'text-amber-700 break-all'}>
                  {diskImage.imageSha256}
                </span>
                <span className="text-slate-500 ml-1">
                  {isPartialHash
                    ? diskImage.sha256Match
                      ? t('imaging.partialMatch')
                      : t('imaging.partialMismatch')
                    : diskImage.sha256Match
                      ? t('imaging.fullMatch')
                      : t('imaging.fullMismatch')}
                </span>
              </div>
            </div>
            {isPartialHash && (
              <p className="text-xs text-amber-700 bg-amber-50 border border-amber-200 rounded-md px-3 py-2">
                {t('imaging.partialWarning', {
                  size: formatBytes(diskImage.totalSectors * diskImage.sectorSize),
                })}
              </p>
            )}
            {integrityVerification && (
              <div className="pt-3 border-t border-slate-100 text-xs space-y-1.5">
                <div className="flex items-center gap-1.5 font-semibold text-slate-800">
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                  <span>{t('imaging.fullVerifyTitle')}</span>
                </div>
                <div className="font-mono break-all">
                  <span className="text-slate-500">{t('imaging.origin')} </span>
                  {integrityVerification.sourceSha256}
                </div>
                <div className="font-mono break-all">
                  <span className="text-slate-500">{t('imaging.clone')} </span>
                  <span className={integrityVerification.intact ? 'text-emerald-700' : 'text-rose-700'}>
                    {integrityVerification.imageSha256}
                  </span>
                </div>
                <p className={integrityVerification.intact ? 'text-emerald-700' : 'text-rose-700'}>
                  {integrityVerification.intact
                    ? t('imaging.identical')
                    : t('imaging.notIdentical')}{' '}
                  · {formatBytes(integrityVerification.imageBytes)} ·{' '}
                  {formatIsoShort(integrityVerification.verifiedAt)}
                  {integrityVerification.resumed ? t('imaging.resumedSuffix') : ''}
                </p>
              </div>
            )}
          </div>

          {/* Visual Sector Map Grid */}
          <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">{t('imaging.bitmapTitle')}</h3>
                <p className="text-xs text-slate-500 mt-0.5">
                  {t('imaging.bitmapSubtitle')}
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-4 text-xs text-slate-600">
                <span>{t('imaging.legendRecovered')}</span>
                <span>{t('imaging.legendTrim')}</span>
                <span>{t('imaging.legendPending')}</span>
                <span>{t('imaging.legendBad')}</span>
              </div>
            </div>

            <div className="grid grid-cols-12 sm:grid-cols-16 md:grid-cols-24 gap-1">
              {bitmapCells.map((cell) => {
                const colorCls =
                  cell.status === 'BAD_SECTOR'
                    ? 'bg-rose-600 hover:bg-rose-700 text-white'
                    : cell.status === 'PENDING'
                      ? 'bg-amber-500 hover:bg-amber-600 text-white'
                      : cell.status === 'TRIM_ZERO'
                        ? 'bg-slate-300 hover:bg-slate-400 text-slate-800'
                        : 'bg-emerald-600 hover:bg-emerald-700 text-white';
                const isSelected = selectedRunIdx === cell.idx;
                return (
                  <button
                    key={cell.idx}
                    type="button"
                    onClick={() => setSelectedRunIdx(cell.idx)}
                    title={t('imaging.cellTitle', {
                      idx: cell.idx + 1,
                      start: cell.startLba,
                      end: cell.endLba,
                      status: cell.status,
                    })}
                    className={`h-6 rounded-xs text-[10px] font-mono tabular-nums transition-opacity cursor-pointer ${colorCls} ${
                      isSelected ? 'ring-2 ring-slate-900 ring-offset-1' : 'opacity-90 hover:opacity-100'
                    }`}
                  >
                    {cell.status === 'BAD_SECTOR' ? '!' : cell.status === 'PENDING' ? '?' : ''}
                  </button>
                );
              })}
            </div>

            {activeCell && (
              <div className="pt-3 border-t border-slate-100 flex flex-wrap items-center justify-between gap-3 text-xs">
                <div className="font-mono tabular-nums text-slate-700">
                  {t('imaging.selectedCellPrefix', {idx: activeCell.idx + 1})}
                  <strong className="text-slate-900">
                    {activeCell.startLba}..{activeCell.endLba}
                  </strong>
                  {t('imaging.selectedCellMiddle')}
                  <strong className="text-slate-900">{activeCell.status}</strong>
                </div>
                <button
                  type="button"
                  onClick={() => onJumpToHex(activeCell.startLba)}
                  className="px-3 py-1.5 text-xs font-medium text-blue-700 bg-blue-50 hover:bg-blue-100 rounded-md whitespace-nowrap cursor-pointer"
                >
                  {t('imaging.inspectLba', {lba: activeCell.startLba})}
                </button>
              </div>
            )}
          </div>

          {/* Sector Map Runs Table */}
          <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-100 flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-900">{t('imaging.runsTitle')}</h3>
                <p className="text-xs text-slate-500 mt-0.5 font-mono tabular-nums">
                  {t('imaging.runsShown', {
                    shown: displayedRuns.length,
                    total: diskImage.runs.length,
                  })}
                </p>
              </div>
              <div className="flex items-center gap-1 p-1 bg-slate-100 rounded-md">
                <button
                  type="button"
                  onClick={() => setRunFilter('all')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                    runFilter === 'all' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {t('imaging.filterAll', {count: diskImage.runs.length})}
                </button>
                <button
                  type="button"
                  onClick={() => setRunFilter('issues')}
                  className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                    runFilter === 'issues' ? 'bg-white text-slate-900 shadow-xs' : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {t('imaging.filterIssues', {
                    count: diskImage.runs.filter(
                      (r) => r.status === 'PENDING' || r.status === 'BAD_SECTOR',
                    ).length,
                  })}
                </button>
              </div>
            </div>

            {displayedRuns.length === 0 ? (
              <div className="p-6 text-center text-sm text-slate-500">
                {t('imaging.noIssues')}
              </div>
            ) : (
              <div className="overflow-x-auto max-h-80 overflow-y-auto">
                <table className="w-full text-xs text-left">
                  <thead className="bg-slate-50 border-b border-slate-200 text-slate-500 sticky top-0">
                    <tr>
                      <th className="py-2.5 px-5 font-medium">{t('imaging.thStart')}</th>
                      <th className="py-2.5 px-4 font-medium text-right">{t('imaging.thSectors')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('triage.status')}</th>
                      <th className="py-2.5 px-4 font-medium text-right">{t('imaging.thAttempts')}</th>
                      <th className="py-2.5 px-4 font-medium">{t('imaging.thDetail')}</th>
                      <th className="py-2.5 px-5 font-medium text-right">{t('imaging.thInspect')}</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-100 font-mono tabular-nums">
                    {displayedRuns.map((run, idx) => (
                      <tr key={`${run.startLba}-${idx}`} className="hover:bg-slate-50/70">
                        <td className="py-2 px-5 text-slate-900 font-medium">{run.startLba}</td>
                        <td className="py-2 px-4 text-right text-slate-700">{run.sectorCount}</td>
                        <td className="py-2 px-4">
                          <span
                            className={`font-sans font-medium ${
                              run.status === 'BAD_SECTOR'
                                ? 'text-rose-700'
                                : run.status === 'PENDING'
                                  ? 'text-amber-700'
                                  : run.status === 'TRIM_ZERO'
                                    ? 'text-slate-500'
                                    : 'text-emerald-700'
                            }`}
                          >
                            {run.status === 'BAD_SECTOR'
                              ? t('imaging.statusBad')
                              : run.status === 'PENDING'
                                ? t('imaging.statusPending')
                                : run.status === 'TRIM_ZERO'
                                  ? t('imaging.statusTrim')
                                  : t('imaging.statusRecovered')}
                          </span>
                        </td>
                        <td className="py-2 px-4 text-right text-slate-700">{run.attempts}</td>
                        <td className="py-2 px-4 font-sans text-slate-600">
                          {run.lastError ?? t('imaging.readVerified')}
                        </td>
                        <td className="py-2 px-5 text-right">
                          <button
                            type="button"
                            onClick={() => onJumpToHex(run.startLba)}
                            className="font-sans text-blue-600 hover:underline whitespace-nowrap cursor-pointer"
                          >
                            {t('imaging.viewLba', {lba: run.startLba})}
                          </button>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </>
      )}
    </div>
  );
}
