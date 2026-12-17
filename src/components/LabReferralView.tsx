import {CheckCircle2, Download, ShieldAlert} from 'lucide-react';
import {useState, type ReactNode} from 'react';
import {withToken} from '../security.ts';
import {t} from '../i18n.ts';
import {
  type DiskDevice,
  formatBytes,
  formatIsoShort,
  type LabReferralRecord,
  type TriageReport,
} from '../types.ts';

interface LabReferralViewProps {
  sessionId: string;
  device: DiskDevice;
  triage: TriageReport;
  labReferral: LabReferralRecord | null;
  busy: boolean;
  onSaveReferral: (payload: {ticketCode: string; targetLab: string; operatorNote: string; reason: string}) => Promise<void>;
  stageNav?: ReactNode;
}

export function LabReferralView({
  sessionId,
  device,
  triage,
  labReferral,
  busy,
  onSaveReferral,
  stageNav,
}: LabReferralViewProps) {
  const [ticketCode, setTicketCode] = useState(
    labReferral?.ticketCode ?? `LAB-${sessionId.slice(-6).toUpperCase()}`,
  );
  const [targetLab, setTargetLab] = useState(
    labReferral?.targetLab ?? t('lab.defaultTarget'),
  );
  const [reason, setReason] = useState(
    labReferral?.reason ??
      (triage.mechanicalSymptoms
        ? t('lab.defaultReasonMechanical')
        : t('lab.defaultReasonPreventive')),
  );
  const [operatorNote, setOperatorNote] = useState(labReferral?.operatorNote ?? '');

  return (
    <div className="space-y-5">
      {stageNav}

      <div className="bg-rose-50/70 border border-rose-200 rounded-lg p-5 flex items-start gap-3.5">
        <ShieldAlert className="w-5 h-5 text-rose-700 mt-0.5 shrink-0" />
        <div className="space-y-1.5">
          <div className="text-xs font-mono text-rose-800">
            {t('lab.bannerKicker')}
          </div>
          <h2 className="text-xl font-semibold text-rose-950">
            {t('lab.bannerTitle')}
          </h2>
          <p className="text-sm text-rose-900 leading-relaxed">
            {t('lab.bannerBodyPrefix')}
            <span className="font-mono tabular-nums">{triage.smart.uncorrectableSectors}</span>
            {t('lab.bannerBodyMiddle')}
            <span className="font-mono tabular-nums">{triage.smart.reallocatedSectors}</span>
            {t('lab.bannerBodySuffix')}
          </p>
        </div>
      </div>

      {/* Hardware Identification for Lab Intake */}
      <div className="bg-white border border-slate-200 rounded-lg p-5">
        <h3 className="text-sm font-semibold text-slate-900 mb-3">
          {t('lab.hardwareTitle')}
        </h3>
        <div className="grid grid-cols-2 md:grid-cols-4 gap-4 text-xs">
          <div>
            <div className="text-slate-500">{t('lab.model')}</div>
            <div className="mt-1 font-medium text-slate-900">{device.model}</div>
          </div>
          <div>
            <div className="text-slate-500">{t('lab.serial')}</div>
            <div className="mt-1 font-mono tabular-nums font-medium text-slate-900">{device.serialNumber}</div>
          </div>
          <div>
            <div className="text-slate-500">{t('lab.interfaceCapacity')}</div>
            <div className="mt-1 font-mono tabular-nums text-slate-900">
              {device.interfaceType} · {formatBytes(device.capacityBytes)}
            </div>
          </div>
          <div>
            <div className="text-slate-500">{t('lab.initialHash')}</div>
            <div className="mt-1 font-mono text-slate-800 break-all">
              {device.sourceSha256 ? `${device.sourceSha256.slice(0, 24)}...` : t('lab.hashRegisteredAtN0')}
            </div>
          </div>
        </div>
      </div>

      {/* Checklist */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-2.5">
        <h3 className="text-sm font-semibold text-slate-900">{t('lab.checklistTitle')}</h3>
        <ul className="text-sm text-slate-600 space-y-1.5 list-disc pl-5">
          <li>{t('lab.check1')}</li>
          <li>
            {t('lab.check2Prefix')}<span className="font-mono text-slate-900">chkdsk /f</span>
            {t('lab.check2Middle')}
            <span className="font-mono text-slate-900">fsck</span>
            {t('lab.check2Suffix')}
          </li>
          <li>
            {t('lab.check3Prefix')}<span className="font-mono">-FVE-FS-</span>
            {t('lab.check3Middle')}
            {triage.bitlockerDetected ? t('lab.detected') : t('lab.notDetected')}
            {t('lab.check3Suffix')}
          </li>
        </ul>
      </div>

      {/* Chain-of-custody registration form */}
      <div className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">{t('lab.custodyTitle')}</h3>
            <p className="text-xs text-slate-500 mt-0.5">
              {t('lab.custodySubtitle')}
            </p>
          </div>
          <a
            href={withToken(`/api/sessions/${encodeURIComponent(sessionId)}/report`)}
            download={`cadena_custodia_nivel5_${sessionId}.txt`}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-800 bg-slate-100 hover:bg-slate-200 rounded-md whitespace-nowrap shrink-0"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{t('lab.downloadReport')}</span>
          </a>
        </div>

        {labReferral && (
          <div className="bg-emerald-50 border border-emerald-200 rounded-md px-4 py-2.5 text-xs text-emerald-900 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-700 shrink-0" />
            <span>
              {t('lab.registeredPrefix', {date: formatIsoShort(labReferral.escalatedAt)})}
              <strong className="font-mono">{labReferral.ticketCode}</strong>
            </span>
          </div>
        )}

        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div className="space-y-1.5">
            <label htmlFor="lab-ticket" className="block font-medium text-slate-700">
              {t('lab.ticketLabel')}
            </label>
            <input
              id="lab-ticket"
              type="text"
              value={ticketCode}
              onChange={(e) => setTicketCode(e.target.value)}
              className="w-full px-3 py-2 border border-slate-300 rounded-md font-mono text-slate-900 bg-white"
            />
          </div>
          <div className="space-y-1.5">
            <label htmlFor="lab-target" className="block font-medium text-slate-700">
              {t('lab.targetLabel')}
            </label>
            <input
              id="lab-target"
              type="text"
              value={targetLab}
              onChange={(e) => setTargetLab(e.target.value)}
              className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900 bg-white"
            />
          </div>
          <div className="space-y-1.5 md:col-span-2">
            <label htmlFor="lab-reason" className="block font-medium text-slate-700">
              {t('lab.reasonLabel')}
            </label>
            <input
              id="lab-reason"
              type="text"
              value={reason}
              onChange={(e) => setReason(e.target.value)}
              className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900 bg-white"
            />
          </div>
          <div className="space-y-1.5 md:col-span-2">
            <label htmlFor="lab-note" className="block font-medium text-slate-700">
              {t('lab.noteLabel')}
            </label>
            <textarea
              id="lab-note"
              rows={3}
              value={operatorNote}
              onChange={(e) => setOperatorNote(e.target.value)}
              placeholder={t('lab.notePlaceholder')}
              className="w-full px-3 py-2 border border-slate-300 rounded-md text-slate-900 bg-white"
            />
          </div>
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            disabled={busy}
            onClick={() => onSaveReferral({ticketCode, targetLab, operatorNote, reason})}
            className="px-4 py-2 text-xs font-medium text-white bg-rose-700 hover:bg-rose-800 rounded-md disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {busy ? t('lab.saving') : t('lab.save')}
          </button>
        </div>
      </div>
    </div>
  );
}
