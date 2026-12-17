import type {MessageKey} from './i18n.ts';
import type {TriageReport} from './types.ts';

export type StageNavTarget =
  | 'triage'
  | 'explorer'
  | 'imaging'
  | 'carving'
  | 'lab_referral';

export interface StageNavItem {
  /** Nivel numérico; la vista de imaging cubre N2 y N3. */
  level: number;
  target: StageNavTarget;
  /** Etiqueta corta que se muestra en la tira. */
  titleKey: MessageKey;
  /** Título completo del nivel, usado en `title` y lectores de pantalla. */
  fullTitleKey: MessageKey;
  /** Sustituye «Nivel {level}» cuando una vista cubre dos niveles. */
  levelLabelKey?: MessageKey;
  state: 'current' | 'done' | 'recommended' | 'available' | 'blocked';
}

export interface StageNavInput {
  stage: StageNavTarget | 'select_device';
  recommendedRoute: TriageReport['recommendedRoute'];
  allowDirectLogicalAnalysis: boolean;
  partitions: number;
  hasImage: boolean;
  carvedFiles: number;
  hasLabReferral: boolean;
}

/**
 * Construye la tira de etapas que cada vista ofrece para navegar sin la
 * escalera lateral retirada. No altera la ruta recomendada; solo refleja el
 * estado y aplica el bloqueo duro: con síntomas mecánicos (o cualquier triaje
 * que desautorice el análisis directo) N1–N4 quedan bloqueados y solo N5
 * permanece disponible.
 */
export function buildStageNavItems(input: StageNavInput): StageNavItem[] {
  const hardLocked = !input.allowDirectLogicalAnalysis;
  const route = input.recommendedRoute;

  const draft: Array<
    Omit<StageNavItem, 'state'> & {
      current: boolean;
      done: boolean;
      recommended: boolean;
    }
  > = [
    {
      level: 0,
      target: 'triage',
      titleKey: 'stageNav.n0',
      fullTitleKey: 'level.0.title',
      current: input.stage === 'triage',
      done: true,
      recommended: false,
    },
    {
      level: 1,
      target: 'explorer',
      titleKey: 'stageNav.n1',
      fullTitleKey: 'level.1.title',
      current: input.stage === 'explorer',
      done: input.partitions > 0,
      recommended: route === 'LEVEL_1_LOGICAL',
    },
    {
      level: 2,
      target: 'imaging',
      titleKey: 'stageNav.n2',
      fullTitleKey: 'level.2.title',
      levelLabelKey: 'stageNav.levels23',
      current: input.stage === 'imaging',
      done: input.hasImage,
      recommended: route === 'LEVEL_2_FAST_IMAGE' || route === 'LEVEL_3_DEEP_IMAGE',
    },
    {
      level: 4,
      target: 'carving',
      titleKey: 'stageNav.n4',
      fullTitleKey: 'level.4.title',
      current: input.stage === 'carving',
      done: input.carvedFiles > 0,
      recommended: false,
    },
    {
      level: 5,
      target: 'lab_referral',
      titleKey: 'stageNav.n5',
      fullTitleKey: 'level.5.title',
      current: input.stage === 'lab_referral',
      done: input.hasLabReferral,
      recommended: route === 'LEVEL_5_LAB_REFERRAL',
    },
  ];

  return draft.map((item): StageNavItem => {
    let state: StageNavItem['state'] = 'available';
    if (item.current) state = 'current';
    else if (hardLocked && item.level >= 1 && item.level <= 4) state = 'blocked';
    else if (item.done) state = 'done';
    else if (item.recommended) state = 'recommended';
    return {
      level: item.level,
      target: item.target,
      titleKey: item.titleKey,
      fullTitleKey: item.fullTitleKey,
      levelLabelKey: item.levelLabelKey,
      state,
    };
  });
}
