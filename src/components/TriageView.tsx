import {
  AlertTriangle,
  ArrowRight,
  Check,
  Copy,
  FileSearch,
  FlaskConical,
  Layers,
  Lock,
  Puzzle,
  ShieldAlert,
  ShieldCheck,
  type LucideIcon,
} from 'lucide-react';
import {useState} from 'react';
import {t, type MessageKey} from '../i18n.ts';
import {
  advisoryExplanation,
  advisoryTitle,
  recommendationCopy,
  recoveryMethods,
  suggestMethodForIntent,
  type RecoveryIntent,
  type RecoveryMethodId,
} from '../triageText.ts';
import {type DiskDevice, formatBytes, formatIsoShort, routeLabel, type TriageReport} from '../types.ts';

interface TriageViewProps {
  device: DiskDevice;
  triage: TriageReport;
  analyzing: boolean;
  onStartLogicalAnalysis: (acknowledgeRisk: boolean) => void;
  onOpenImaging: () => void;
  onOpenCarving: () => void;
  onOpenLabReferral: () => void;
  onChooseAnotherDevice: () => void;
}

interface MethodMeta {
  titleKey: MessageKey;
  descKey: MessageKey;
  icon: LucideIcon;
}

const INTENT_OPTIONS: Array<{id: RecoveryIntent; labelKey: MessageKey}> = [
  {id: 'deleted', labelKey: 'methods.intent.deleted'},
  {id: 'not_mounting', labelKey: 'methods.intent.notMounting'},
  {id: 'noise', labelKey: 'methods.intent.noise'},
  {id: 'clone', labelKey: 'methods.intent.clone'},
];

/** Presentación de cada método; la lógica de bloqueo vive en triageText.ts. */
const METHOD_META: Record<RecoveryMethodId, MethodMeta> = {
  logical: {
    titleKey: 'methods.n1.title',
    descKey: 'methods.n1.desc',
    icon: FileSearch,
  },
  fast_image: {
    titleKey: 'methods.n2.title',
    descKey: 'methods.n2.desc',
    icon: Copy,
  },
  deep_image: {
    titleKey: 'methods.n3.title',
    descKey: 'methods.n3.desc',
    icon: Layers,
  },
  carving: {
    titleKey: 'methods.n4.title',
    descKey: 'methods.n4.desc',
    icon: Puzzle,
  },
  lab: {
    titleKey: 'methods.n5.title',
    descKey: 'methods.n5.desc',
    icon: FlaskConical,
  },
};

export function TriageView({
  device,
  triage,
  analyzing,
  onStartLogicalAnalysis,
  onOpenImaging,
  onOpenCarving,
  onOpenLabReferral,
  onChooseAnotherDevice,
}: TriageViewProps) {
  const [ackRisk, setAckRisk] = useState(false);
  const [expertMode, setExpertMode] = useState(false);
  const [intent, setIntent] = useState<RecoveryIntent | null>(null);
  const recommendation = recommendationCopy(triage);
  const methods = recoveryMethods(triage, expertMode);
  const hardLocked = methods.some((method) => method.hardLocked);
  const needsAck = triage.requiresExplicitRiskAck;
  const suggested = intent ? suggestMethodForIntent(triage, intent, methods) : null;
  const suggestedTitle = suggested
    ? t(METHOD_META[suggested].titleKey)
    : null;

  const runMethod = (id: RecoveryMethodId) => {
    if (id === 'logical') {
      onStartLogicalAnalysis(ackRisk);
    } else if (id === 'fast_image' || id === 'deep_image') {
      onOpenImaging();
    } else if (id === 'carving') {
      onOpenCarving();
    } else {
      onOpenLabReferral();
    }
  };

  const riskBannerClasses =
    triage.overallRisk === 'CRITICO'
      ? 'bg-rose-50/70 border-rose-200 text-rose-950'
      : triage.overallRisk === 'PRECAUCION'
        ? 'bg-amber-50/70 border-amber-200 text-amber-950'
        : 'bg-emerald-50/60 border-emerald-200 text-emerald-950';

  const riskStatusLabel =
    triage.overallRisk === 'CRITICO'
      ? t('sev.critical')
      : triage.overallRisk === 'PRECAUCION'
        ? t('sev.warning')
        : t('sev.nominal');

  const riskStatusTone =
    triage.overallRisk === 'CRITICO'
      ? 'text-rose-700'
      : triage.overallRisk === 'PRECAUCION'
        ? 'text-amber-700'
        : 'text-emerald-700';

  return (
    <div className="space-y-6">
      {/* Device identity strip */}
      <div className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <div className="text-xs text-slate-500 flex flex-wrap items-center gap-2">
              <span>{t('triage.kicker')}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{device.interfaceType}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{formatBytes(device.capacityBytes)}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">{t('select.serial', {serial: device.serialNumber})}</span>
            </div>
            <h2 className="text-xl font-semibold text-slate-900 mt-1">{device.displayName}</h2>
          </div>
          <button
            type="button"
            onClick={onChooseAnotherDevice}
            className="px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-300 rounded-md hover:bg-slate-50 transition-colors whitespace-nowrap shrink-0"
          >
            {t('session.changeDevice')}
          </button>
        </div>

        <div className="mt-4 pt-4 border-t border-slate-100 grid grid-cols-2 md:grid-cols-4 gap-4 text-sm">
          <div>
            <div className="text-xs text-slate-500">{t('triage.stability')}</div>
            <div className={`mt-0.5 font-medium ${riskStatusTone}`}>{riskStatusLabel}</div>
          </div>
          <div>
            <div className="text-xs text-slate-500">{t('triage.latency')}</div>
            <div className="mt-0.5 font-mono tabular-nums text-slate-900">
              {t('triage.latencyValue', {
                ms: triage.smart.readLatencyMsP95,
                timeouts: triage.smart.ioTimeoutsObserved,
              })}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500">{t('triage.bitlocker')}</div>
            <div className="mt-0.5 font-medium text-slate-900">
              {triage.bitlockerDetected ? t('triage.bitlockerDetected') : t('lab.notDetected')}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-500">{t('triage.trim')}</div>
            <div className="mt-0.5 font-medium text-slate-900">
              {triage.trimLikely ? t('triage.trimYes') : t('triage.no')}
            </div>
          </div>
        </div>
      </div>

      {/* Route decision banner */}
      <div className={`border rounded-lg p-5 ${riskBannerClasses}`}>
        <div className="flex items-start gap-3">
          {triage.overallRisk === 'CRITICO' ? (
            <ShieldAlert className="w-5 h-5 text-rose-700 mt-0.5 shrink-0" />
          ) : triage.overallRisk === 'PRECAUCION' ? (
            <AlertTriangle className="w-5 h-5 text-amber-700 mt-0.5 shrink-0" />
          ) : (
            <ShieldCheck className="w-5 h-5 text-emerald-700 mt-0.5 shrink-0" />
          )}
          <div className="flex-1 min-w-0">
            <div className="text-xs font-medium opacity-80">
              {t('triage.routeDecision', {route: routeLabel(triage.recommendedRoute)})}
            </div>
            <h3 className="text-base font-semibold mt-0.5">{recommendation.headline}</h3>
            <p className="text-sm mt-1.5 leading-relaxed opacity-90">{recommendation.detail}</p>
          </div>
        </div>
      </div>

      {/* Advisories */}
      <div className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-100">
        <div className="px-5 py-3.5 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">{t('triage.findings')}</h3>
          <span className="text-xs text-slate-500 font-mono tabular-nums">
            {t('triage.evaluated', {date: formatIsoShort(triage.evaluatedAt)})}
          </span>
        </div>
        {triage.advisories.map((adv) => {
          const title = advisoryTitle(adv, triage.smart, device);
          const explanation = advisoryExplanation(adv);
          const sevColor =
            adv.severity === 'CRITICO'
              ? 'text-rose-700'
              : adv.severity === 'PRECAUCION'
                ? 'text-amber-700'
                : 'text-emerald-700';
          const sevGlyph =
            adv.severity === 'CRITICO'
              ? t('sev.critical')
              : adv.severity === 'PRECAUCION'
                ? t('sev.warning')
                : t('sev.nominal');
          return (
            <div key={adv.code} className="px-5 py-3.5 flex flex-col gap-1">
              <div className="flex items-center gap-2 text-sm">
                <span className={`font-medium ${sevColor}`}>{sevGlyph}</span>
                <span aria-hidden="true" className="text-slate-300">
                  ·
                </span>
                <span className="font-medium text-slate-900">{title}</span>
              </div>
              <p className="text-sm text-slate-600 leading-relaxed">{explanation}</p>
            </div>
          );
        })}
      </div>

      {triage.recommendedRoute !== 'LEVEL_1_LOGICAL' && (
        <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5">
          <h3 className="text-sm font-semibold text-slate-900">
            {t('triage.protocol', {route: routeLabel(triage.recommendedRoute)})}
          </h3>
          {triage.recommendedRoute === 'LEVEL_5_LAB_REFERRAL' ? (
            <ul className="text-sm text-slate-600 space-y-1.5 list-disc pl-5">
              <li>{t('triage.labStep1')}</li>
              <li>
                {t('triage.labStep2Prefix')}<span className="font-mono text-slate-800">chkdsk /f</span>
                {t('triage.labStep2Suffix')}
              </li>
              <li>
                {t('triage.labStep3Prefix')}<span className="font-mono">{device.model}</span>
                {t('triage.labStep3Middle')}<span className="font-mono">{device.serialNumber}</span>
                {t('triage.labStep3Suffix')}
              </li>
            </ul>
          ) : (
            <ul className="text-sm text-slate-600 space-y-1.5 list-disc pl-5">
              <li>{t('triage.optStep1')}</li>
              <li>
                {t('triage.optStep2Prefix')}<span className="font-mono text-slate-800">O_RDONLY</span>
                {t('triage.optStep2Suffix')}
              </li>
              <li>
                {t('triage.optStep3Prefix')}<span className="font-mono text-slate-800">chkdsk /f</span>
                {t('triage.optStep3Suffix')}
              </li>
            </ul>
          )}
        </div>
      )}

      {/* SMART Telemetry Table */}
      <div className="bg-white border border-slate-200 rounded-lg overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-100 flex items-center justify-between">
          <h3 className="text-sm font-semibold text-slate-900">{t('triage.smartTitle')}</h3>
          <span className="text-xs text-slate-500">
            {triage.smart.smartSupported
              ? t('triage.smartSummary', {
                  temp: triage.smart.temperatureC ?? '—',
                  hours: triage.smart.powerOnHours ?? '—',
                })
              : t('triage.smartUnknown')}
          </span>
        </div>

        {triage.smart.attributes.length > 0 ? (
          <div className="overflow-x-auto">
            <table className="w-full text-sm text-left">
              <thead className="bg-slate-50 border-b border-slate-200 text-xs text-slate-500">
                <tr>
                  <th className="py-2.5 px-5 font-medium">ID</th>
                  <th className="py-2.5 px-4 font-medium">{t('triage.attr')}</th>
                  <th className="py-2.5 px-4 font-medium text-right">{t('triage.raw')}</th>
                  <th className="py-2.5 px-4 font-medium text-right">{t('triage.normalized')}</th>
                  <th className="py-2.5 px-4 font-medium text-right">{t('triage.threshold')}</th>
                  <th className="py-2.5 px-5 font-medium">{t('triage.status')}</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100">
                {triage.smart.attributes.map((attr) => (
                  <tr key={attr.id} className="hover:bg-slate-50/70">
                    <td className="py-2.5 px-5 font-mono tabular-nums text-slate-500">
                      0x{attr.id.toString(16).toUpperCase().padStart(2, '0')}
                    </td>
                    <td className="py-2.5 px-4 font-medium text-slate-900">{attr.name}</td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-900">
                      {attr.rawValue}
                      {attr.unit ? ` ${attr.unit}` : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-600">
                      {attr.normalized}
                    </td>
                    <td className="py-2.5 px-4 font-mono tabular-nums text-right text-slate-600">
                      {attr.threshold}
                    </td>
                    <td className="py-2.5 px-5">
                      <span
                        className={`text-xs font-medium ${
                          attr.status === 'CRITICO'
                            ? 'text-rose-700'
                            : attr.status === 'PRECAUCION'
                              ? 'text-amber-700'
                              : 'text-emerald-700'
                        }`}
                      >
                        {attr.status === 'CRITICO'
                          ? t('sev.critical')
                          : attr.status === 'PRECAUCION'
                            ? t('sev.warning')
                            : t('sev.nominal')}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <div className="px-5 py-4 text-sm text-slate-600">
            {t('triage.reassigned')} <span className="font-mono tabular-nums">{triage.smart.reallocatedSectors}</span> ·{' '}
            {t('triage.pending')} <span className="font-mono tabular-nums">{triage.smart.pendingSectors}</span> ·{' '}
            {t('triage.uncorrectable')} <span className="font-mono tabular-nums">{triage.smart.uncorrectableSectors}</span>
          </div>
        )}
      </div>

      {/* Recovery methods panel: recommendation as advisor, safety as hard lock */}
      <section
        aria-labelledby="methods-heading"
        className="bg-white border border-slate-200 rounded-lg overflow-hidden"
      >
        <div className="px-5 py-4 border-b border-slate-100 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0">
            <h3 id="methods-heading" className="text-sm font-semibold text-slate-900">
              {t('methods.heading')}
            </h3>
            <p className="text-xs text-slate-500 mt-1 max-w-2xl leading-relaxed">
              {t('methods.subtitle')}
            </p>
          </div>
          <label className="inline-flex items-center gap-2 text-xs font-medium text-slate-700 cursor-pointer shrink-0">
            <input
              type="checkbox"
              checked={expertMode}
              onChange={(e) => setExpertMode(e.target.checked)}
              className="h-4 w-4 rounded border-slate-300 text-amber-600 focus:ring-amber-500"
            />
            {t('methods.expert')}
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-2 px-5 py-3 border-b border-slate-100">
          <span className="text-xs font-medium text-slate-500 mr-1">
            {t('methods.intent.title')}
          </span>
          {INTENT_OPTIONS.map((option) => {
            const selected = intent === option.id;
            return (
              <button
                key={option.id}
                type="button"
                aria-pressed={selected}
                onClick={() => setIntent(selected ? null : option.id)}
                className={`px-3 py-1.5 rounded-full border text-xs font-medium transition-colors cursor-pointer ${
                  selected
                    ? 'bg-violet-100 border-violet-300 text-violet-800'
                    : 'bg-white border-slate-300 text-slate-700 hover:bg-slate-50'
                }`}
              >
                {t(option.labelKey)}
              </button>
            );
          })}
        </div>

        {intent && (
          <p className="px-5 pt-3 text-xs text-violet-800" aria-live="polite">
            {suggestedTitle
              ? t('methods.intent.hint', {method: suggestedTitle})
              : t('methods.intent.none')}
          </p>
        )}

        {hardLocked ? (
          <div
            role="alert"
            className="mx-5 mt-4 flex items-start gap-2 rounded-md border border-rose-200 bg-rose-50/70 px-4 py-3 text-sm text-rose-900"
          >
            <ShieldAlert className="w-4 h-4 mt-0.5 shrink-0 text-rose-700" />
            <span>{t('methods.hardStop')}</span>
          </div>
        ) : expertMode ? (
          <p className="mx-5 mt-4 rounded-md border border-amber-200 bg-amber-50/70 px-3 py-2 text-xs text-amber-800">
            {t('methods.expertOn')}
          </p>
        ) : null}

        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 p-5">
          {methods.map((method) => {
            const meta = METHOD_META[method.id];
            const Icon = meta.icon;
            const isLogical = method.id === 'logical';
            const disabled =
              !method.enabled || analyzing || (isLogical && needsAck && !ackRisk);

            const cardTone = method.hardLocked
              ? 'border-slate-200 bg-slate-50/60'
              : method.softLocked
                ? 'border-amber-200 bg-amber-50/40'
                : method.recommended
                  ? 'border-blue-300 bg-blue-50/40 ring-1 ring-blue-200'
                  : 'border-slate-200 bg-white';

            const iconTone = method.hardLocked
              ? 'bg-slate-100 border-slate-200 text-slate-400'
              : method.recommended
                ? 'bg-blue-100 border-blue-200 text-blue-700'
                : 'bg-slate-100 border-slate-200 text-slate-600';

            const buttonTone = method.recommended
              ? 'text-white bg-blue-600 hover:bg-blue-700'
              : method.id === 'lab'
                ? 'text-white bg-rose-700 hover:bg-rose-800'
                : 'text-slate-800 bg-white border border-slate-300 hover:bg-slate-50';

            return (
              <div
                key={method.id}
                className={`rounded-lg border p-4 flex flex-col gap-3 ${cardTone}`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2.5 min-w-0">
                    <span className={`grid place-items-center w-8 h-8 rounded-md border shrink-0 ${iconTone}`}>
                      <Icon className="w-4 h-4" />
                    </span>
                    <div className="min-w-0">
                      <div className="text-sm font-semibold text-slate-900">{t(meta.titleKey)}</div>
                      <div className="text-[11px] text-slate-500">
                        {t('rail.level', {level: method.level})}
                      </div>
                    </div>
                  </div>
                  {method.recommended && (
                    <span className="inline-flex items-center gap-1 rounded-full bg-blue-100 px-2 py-0.5 text-[10px] font-semibold text-blue-800 whitespace-nowrap">
                      <Check className="w-3 h-3" aria-hidden="true" />
                      {t('methods.recommended')}
                    </span>
                  )}
                </div>
                {suggested === method.id && (
                  <div>
                    <span className="inline-flex items-center rounded-full bg-violet-100 px-2 py-0.5 text-[10px] font-semibold text-violet-800 whitespace-nowrap">
                      {t('methods.intent.badge')}
                    </span>
                  </div>
                )}

                <p className="text-xs text-slate-600 leading-relaxed flex-1">{t(meta.descKey)}</p>

                {method.hardLocked && (
                  <div className="flex items-start gap-1.5 text-xs text-rose-700">
                    <Lock className="w-3.5 h-3.5 mt-0.5 shrink-0" aria-hidden="true" />
                    <span>{t('methods.lockedHard')}</span>
                  </div>
                )}
                {method.softLocked && (
                  <div className="flex flex-col gap-0.5 text-xs text-amber-700">
                    <span className="inline-flex items-center gap-1.5 font-medium">
                      <Lock className="w-3.5 h-3.5" aria-hidden="true" />
                      {t('methods.lockedSoft')}
                    </span>
                    <span className="text-amber-700/90">{t('methods.lockedSoftDetail')}</span>
                  </div>
                )}

                {isLogical && needsAck && method.enabled && (
                  <label className="flex items-start gap-2 text-xs text-slate-700 cursor-pointer">
                    <input
                      type="checkbox"
                      checked={ackRisk}
                      onChange={(e) => setAckRisk(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded border-slate-300 text-blue-600 focus:ring-blue-500"
                    />
                    <span>{t('methods.ack')}</span>
                  </label>
                )}

                <button
                  type="button"
                  disabled={disabled}
                  onClick={() => runMethod(method.id)}
                  className={`mt-auto inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium rounded-md transition-colors whitespace-nowrap ${
                    disabled
                      ? 'bg-slate-100 text-slate-400 border border-slate-200 cursor-not-allowed'
                      : `cursor-pointer ${buttonTone}`
                  }`}
                >
                  <span>
                    {isLogical
                      ? analyzing
                        ? t('triage.analyzing')
                        : t('methods.start')
                      : t('methods.open')}
                  </span>
                  {!method.hardLocked && <ArrowRight className="w-4 h-4" aria-hidden="true" />}
                </button>
              </div>
            );
          })}
        </div>

        <div className="border-t border-slate-100 px-5 py-3 text-xs text-slate-500">
          {t('methods.footer')}
        </div>
      </section>
    </div>
  );
}
