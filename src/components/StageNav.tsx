import {Check, ChevronRight, ShieldAlert} from 'lucide-react';
import {t} from '../i18n.ts';
import type {StageNavItem} from '../stageNav.ts';

interface StageNavProps {
  items: StageNavItem[];
  onSelect: (item: StageNavItem) => void;
}

const STATE_TONE: Record<StageNavItem['state'], string> = {
  current: 'bg-blue-50 border-blue-300 text-blue-900',
  done: 'bg-emerald-50/70 border-emerald-200 text-emerald-900',
  recommended: 'bg-white border-blue-200 text-slate-800',
  available: 'bg-white border-slate-200 text-slate-700 hover:bg-slate-50',
  blocked: 'bg-slate-50 border-slate-200 text-slate-400',
};

/**
 * Navegación entre etapas dentro de cada vista. Sustituye a la escalera
 * lateral: no cambia la ruta recomendada, solo permite moverse sin dejar
 * pantallas sin salida. Las etapas bloqueadas por seguridad siguen
 * deshabilitadas siempre.
 */
export function StageNav({items, onSelect}: StageNavProps) {
  const hasBlocked = items.some((item) => item.state === 'blocked');

  return (
    <div className="space-y-2">
      <nav aria-label={t('stageNav.label')} className="bg-white border border-slate-200 rounded-lg p-1.5">
        <ol className="flex flex-wrap items-stretch gap-1">
          {items.map((item, index) => {
            const blocked = item.state === 'blocked';
            const isCurrent = item.state === 'current';
            const levelLabel = item.levelLabelKey
              ? t(item.levelLabelKey)
              : t('rail.level', {level: item.level});
            const fullTitle = `${levelLabel} · ${t(item.fullTitleKey)}`;
            return (
              <li key={item.target} className="flex items-stretch">
                <button
                  type="button"
                  disabled={blocked}
                  aria-current={isCurrent ? 'step' : undefined}
                  aria-label={blocked ? `${fullTitle}. ${t('stageNav.blocked')}` : fullTitle}
                  title={blocked ? `${fullTitle}. ${t('stageNav.blocked')}` : fullTitle}
                  onClick={() => onSelect(item)}
                  className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-md border text-xs transition-colors ${
                    blocked ? 'cursor-not-allowed' : 'cursor-pointer'
                  } ${STATE_TONE[item.state]}`}
                >
                  <span className="font-mono tabular-nums text-[10px] opacity-70">{levelLabel}</span>
                  <span className="font-medium whitespace-nowrap">{t(item.titleKey)}</span>
                  {item.state === 'done' && <Check className="w-3 h-3" aria-hidden="true" />}
                  {item.state === 'recommended' && (
                    <span className="rounded-full bg-blue-100 px-1.5 py-0.5 text-[10px] font-semibold text-blue-800">
                      {t('rail.statusRecommended')}
                    </span>
                  )}
                </button>
                {index < items.length - 1 && (
                  <ChevronRight className="w-3.5 h-3.5 self-center text-slate-300 mx-0.5" aria-hidden="true" />
                )}
              </li>
            );
          })}
        </ol>
      </nav>
      {hasBlocked && (
        <p className="flex items-center gap-1.5 text-xs text-rose-700" role="note">
          <ShieldAlert className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
          <span>{t('stageNav.blockedNote')}</span>
        </p>
      )}
    </div>
  );
}
