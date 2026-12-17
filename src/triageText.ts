//! Textos del triaje N0 traducidos en la interfaz.
//!
//! El motor Rust conserva los textos en español porque forman parte del
//! informe forense y de la auditoría. Para la pantalla de triaje se traducen
//! por sus códigos estables: los avisos ya traen `code` y la recomendación
//! incluye `recommendationCode`. Si un código no se reconoce (por ejemplo, una
//! sesión guardada por una versión anterior), se muestra el texto original del
//! motor para no perder información.

import {t} from './i18n.ts';
import type {
  DiskDevice,
  SmartTelemetry,
  TriageAdvisory,
  TriageReport,
} from './types.ts';

/**
 * Atributos SMART críticos que no son los contadores clásicos 5/197/198.
 * Réplica de `critical_smart_attributes` del motor para reconstruir el título
 * con los mismos nombres (hasta cuatro).
 */
function criticalAttributeNames(smart: SmartTelemetry): string[] {
  return smart.attributes
    .filter(
      (attribute) =>
        attribute.status === 'CRITICO' &&
        attribute.id !== 5 &&
        attribute.id !== 197 &&
        attribute.id !== 198,
    )
    .map((attribute) => attribute.name)
    .slice(0, 4);
}

/**
 * Valor crudo de un atributo SMART por ID (0 si no está). Réplica de
 * `smart_attribute_raw` del motor para reconstruir los contadores de interfaz
 * ATA (199 CRC / 188 Command_Timeout) sin depender de los totales del informe.
 */
function smartAttributeRaw(smart: SmartTelemetry, id: number): number {
  const attribute = smart.attributes.find((entry) => entry.id === id);
  return attribute ? Math.max(0, Math.trunc(attribute.rawValue)) : 0;
}

/** Título localizado de un aviso del triaje. */
export function advisoryTitle(
  advisory: TriageAdvisory,
  smart: SmartTelemetry,
  device?: DiskDevice,
): string {
  switch (advisory.code) {
    case 'MECH_SYMPTOMS':
      return t('triage.adv.mech.title');
    case 'SMART_BAD_SECTORS':
      return t('triage.adv.badSectors.title', {
        reallocated: smart.reallocatedSectors,
        pending: smart.pendingSectors,
      });
    case 'SMART_CRITICAL_ATTRIBUTE': {
      const names = criticalAttributeNames(smart);
      return names.length > 0
        ? t('triage.adv.criticalAttribute.title', {names: names.join(', ')})
        : advisory.title;
    }
    case 'IO_INSTABILITY':
      return t('triage.adv.ioInstability.title', {
        ms: smart.readLatencyMsP95,
        timeouts: smart.ioTimeoutsObserved,
      });
    case 'INTERFACE_ERRORS':
      return t('triage.adv.interface.title', {
        crc: smartAttributeRaw(smart, 199),
        timeouts: smartAttributeRaw(smart, 188),
      });
    case 'BITLOCKER_DETECTED':
      return t('triage.adv.bitlocker.title');
    case 'SSD_TRIM_LIMITATION':
      return t('triage.adv.trim.title');
    case 'SMART_UNAVAILABLE':
      return t('triage.adv.smartUnavailable.title');
    case 'SMART_SOURCE_SMARTCTL':
      return t('triage.adv.smartctl.title');
    case 'MOUNTED_VOLUME':
      return device?.mountPoint
        ? t('triage.adv.mounted.title', {mount: device.mountPoint})
        : advisory.title;
    case 'HEALTHY_NOMINAL':
      return t('triage.adv.healthy.title');
    default:
      return advisory.title;
  }
}

/** Explicación localizada de un aviso del triaje. */
export function advisoryExplanation(advisory: TriageAdvisory): string {
  switch (advisory.code) {
    case 'MECH_SYMPTOMS':
      return t('triage.adv.mech.explanation');
    case 'SMART_BAD_SECTORS':
      return t('triage.adv.badSectors.explanation');
    case 'SMART_CRITICAL_ATTRIBUTE':
      return t('triage.adv.criticalAttribute.explanation');
    case 'IO_INSTABILITY':
      return t('triage.adv.ioInstability.explanation');
    case 'INTERFACE_ERRORS':
      return t('triage.adv.interface.explanation');
    case 'BITLOCKER_DETECTED':
      return t('triage.adv.bitlocker.explanation');
    case 'SSD_TRIM_LIMITATION':
      return t('triage.adv.trim.explanation');
    case 'SMART_UNAVAILABLE':
      return t('triage.adv.smartUnavailable.explanation');
    case 'SMART_SOURCE_SMARTCTL':
      return t('triage.adv.smartctl.explanation');
    case 'MOUNTED_VOLUME':
      return t('triage.adv.mounted.explanation');
    case 'HEALTHY_NOMINAL':
      return t('triage.adv.healthy.explanation');
    default:
      return advisory.explanation;
  }
}

export interface RecommendationCopy {
  headline: string;
  detail: string;
}

/** Recomendación localizada según el código estable del informe. */
export function recommendationCopy(report: TriageReport): RecommendationCopy {
  switch (report.recommendationCode) {
    case 'LOGICAL_OK':
      return {
        headline: t('triage.reco.logicalOk.headline'),
        detail: t('triage.reco.logicalOk.detail'),
      };
    case 'LAB_STOP':
      return {
        headline: t('triage.reco.labStop.headline'),
        detail: t('triage.reco.labStop.detail'),
      };
    case 'DEEP_IMAGE_CRITICAL_ATTRIBUTE':
      return {
        headline: t('triage.reco.deepCritical.headline'),
        detail: t('triage.reco.deepCritical.detail'),
      };
    case 'DEEP_IMAGE_BAD_SECTORS':
      return {
        headline: t('triage.reco.deepBadSectors.headline'),
        detail: t('triage.reco.deepBadSectors.detail'),
      };
    case 'FAST_IMAGE_WEAR':
      return {
        headline: t('triage.reco.fastWear.headline'),
        detail: t('triage.reco.fastWear.detail'),
      };
    case 'FAST_IMAGE':
      return {
        headline: t('triage.reco.fastImage.headline'),
        detail: t('triage.reco.fastImage.detail'),
      };
    case 'FAST_IMAGE_SMART_UNKNOWN':
      return {
        headline: t('triage.reco.smartUnknown.headline'),
        detail: t('triage.reco.smartUnknown.detail'),
      };
    default:
      return {
        headline: report.recommendationHeadline,
        detail: report.recommendationDetail,
      };
  }
}

/** Métodos de recuperación ofrecidos en el panel híbrido tras el triaje. */
export type RecoveryMethodId =
  | 'logical'
  | 'fast_image'
  | 'deep_image'
  | 'carving'
  | 'lab';

export interface RecoveryMethodState {
  id: RecoveryMethodId;
  level: number;
  recommended: boolean;
  /** Bloqueo duro: el modo experto no puede saltarlo. */
  hardLocked: boolean;
  /** Bloqueo por recomendación: el modo experto sí lo revela. */
  softLocked: boolean;
  enabled: boolean;
}

const METHOD_LEVELS: Array<{id: RecoveryMethodId; level: number}> = [
  {id: 'logical', level: 1},
  {id: 'fast_image', level: 2},
  {id: 'deep_image', level: 3},
  {id: 'carving', level: 4},
  {id: 'lab', level: 5},
];

function recommendedLevel(route: TriageReport['recommendedRoute']): number {
  switch (route) {
    case 'LEVEL_1_LOGICAL':
      return 1;
    case 'LEVEL_2_FAST_IMAGE':
      return 2;
    case 'LEVEL_3_DEEP_IMAGE':
      return 3;
    case 'LEVEL_5_LAB_REFERRAL':
      return 5;
    default:
      return 1;
  }
}

/**
 * Estado del panel de métodos para un triaje dado.
 *
 * - Recomendado: coincide con la ruta del triaje.
 * - Bloqueo duro: el triaje pidió parar (`allowDirectLogicalAnalysis=false`).
 *   Solo el laboratorio queda disponible y el modo experto no lo cambia.
 * - Bloqueo suave: método desaconsejado (carving antes de una imagen
 *   recomendada). El modo experto lo habilita, pero nunca un bloqueo duro.
 */
export function recoveryMethods(
  report: TriageReport,
  expertMode: boolean,
): RecoveryMethodState[] {
  // Si el triaje pidió parar, el laboratorio es la única ruta válida aunque
  // la ruta guardada sea antigua o inconsistente.
  const routeLevel = report.allowDirectLogicalAnalysis
    ? recommendedLevel(report.recommendedRoute)
    : 5;
  const imagingRecommended = routeLevel === 2 || routeLevel === 3;
  return METHOD_LEVELS.map(({id, level}) => {
    const hardLocked = !report.allowDirectLogicalAnalysis && level !== 5;
    const softLocked =
      !hardLocked && id === 'carving' && imagingRecommended && !expertMode;
    return {
      id,
      level,
      recommended: level === routeLevel,
      hardLocked,
      softLocked,
      enabled: !hardLocked && !softLocked,
    };
  });
}

/**
 * Objetivos habituales del usuario. Cada preset solo sugiere un método; no
 * cambia bloqueos ni la ruta del triaje.
 */
export type RecoveryIntent = 'deleted' | 'not_mounting' | 'noise' | 'clone';

const INTENT_PREFERENCE: Record<
  RecoveryIntent,
  RecoveryMethodId[]
> = {
  deleted: ['logical', 'lab'],
  not_mounting: ['deep_image', 'fast_image', 'lab'],
  noise: ['lab'],
  clone: ['fast_image', 'deep_image', 'lab'],
};

/**
 * Método sugerido para un objetivo, respetando bloqueos y la recomendación.
 *
 * - `noise` prioriza siempre el laboratorio: hacer ruido es una señal física
 *   que no conviene castigar con lecturas.
 * - `deleted` prefiere el análisis lógico y cae a laboratorio si está bloqueado.
 * - `not_mounting` prefiere la imagen profunda (o la rápida si es la única).
 * - `clone` respeta la ruta: si el triaje pide imagen profunda, la sugiere;
 *   si no, la rápida.
 */
export function suggestMethodForIntent(
  report: TriageReport,
  intent: RecoveryIntent,
  methods: RecoveryMethodState[],
): RecoveryMethodId | null {
  const isEnabled = (id: RecoveryMethodId) =>
    methods.some((method) => method.id === id && method.enabled);

  if (intent === 'clone' && report.recommendedRoute === 'LEVEL_3_DEEP_IMAGE' && isEnabled('deep_image')) {
    return 'deep_image';
  }
  for (const id of INTENT_PREFERENCE[intent]) {
    if (isEnabled(id)) return id;
  }
  return null;
}

/**
 * Resumen de estabilidad localizado. La UI no lo muestra hoy (solo aparece en
 * el informe), pero se expone para que el mismo criterio esté disponible si se
 * añade a la pantalla.
 */
export function stabilitySummaryText(
  report: TriageReport,
  device: DiskDevice,
): string {
  const smart = report.smart;
  const smartUnknown =
    !smart.smartSupported && device.isSystemBlockDevice === true;
  if (smart.smartSupported) {
    return t('triage.summary.supported', {
      ms: smart.readLatencyMsP95,
      reallocated: smart.reallocatedSectors,
      pending: smart.pendingSectors,
      timeouts: smart.ioTimeoutsObserved,
    });
  }
  if (smartUnknown) {
    return t('triage.summary.unknown', {
      ms: smart.readLatencyMsP95,
      timeouts: smart.ioTimeoutsObserved,
    });
  }
  return t('triage.summary.partial', {
    interface: device.interfaceType,
    ms: smart.readLatencyMsP95,
  });
}
