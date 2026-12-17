//! Localización del triaje N0 en la interfaz.
//!
//! El motor conserva los textos en español (forman parte del informe), pero la
//! pantalla traduce avisos y recomendación por sus códigos estables. Estas
//! pruebas fijan los dos caminos: la traducción por código y el respaldo al
//! texto del motor cuando falta el código (sesiones antiguas o códigos nuevos).

import assert from 'node:assert/strict';
import {test} from 'node:test';

import type {DiskDevice, SmartTelemetry, TriageAdvisory, TriageReport} from '../shared/contract.ts';
import {setLocale} from '../src/i18n.ts';
import {
  advisoryExplanation,
  advisoryTitle,
  recommendationCopy,
  recoveryMethods,
  suggestMethodForIntent,
} from '../src/triageText.ts';

function smartTelemetry(overrides: Partial<SmartTelemetry> = {}): SmartTelemetry {
  return {
    smartSupported: true,
    temperatureC: 41,
    powerOnHours: 1200,
    reallocatedSectors: 22,
    pendingSectors: 14,
    uncorrectableSectors: 2,
    readLatencyMsP95: 235,
    ioTimeoutsObserved: 2,
    trimEnabledLikely: false,
    mechanicalSymptoms: false,
    attributes: [
      {
        id: 197,
        name: 'Current_Pending_Sector',
        rawValue: 14,
        normalized: 90,
        threshold: 0,
        status: 'CRITICO',
      },
      {
        id: 194,
        name: 'Temperature_Celsius',
        rawValue: 45,
        normalized: 55,
        threshold: 0,
        status: 'NOMINAL',
        unit: '°C',
      },
    ],
    ...overrides,
  };
}

function report(overrides: Partial<TriageReport> = {}): TriageReport {
  return {
    sessionId: 'ses-test',
    deviceId: 'dev-test',
    evaluatedAt: '2026-12-14T08:00:00Z',
    overallRisk: 'PRECAUCION',
    recommendedRoute: 'LEVEL_3_DEEP_IMAGE',
    recommendationCode: 'DEEP_IMAGE_BAD_SECTORS',
    recommendationHeadline: 'Cabecera del motor en español',
    recommendationDetail: 'Detalle del motor en español',
    allowDirectLogicalAnalysis: true,
    requiresExplicitRiskAck: false,
    bitlockerDetected: false,
    bitlockerPartitionOffsets: [],
    trimLikely: false,
    mechanicalSymptoms: false,
    stabilitySummary: 'Resumen del motor en español',
    smart: smartTelemetry(),
    advisories: [],
    ...overrides,
  };
}

function advisory(overrides: Partial<TriageAdvisory> = {}): TriageAdvisory {
  return {
    code: 'SMART_BAD_SECTORS',
    severity: 'CRITICO',
    title: 'Título del motor',
    explanation: 'Explicación del motor',
    ...overrides,
  };
}

test('los avisos se traducen por código con los números de la telemetría', () => {
  setLocale('es');
  const smart = smartTelemetry();
  assert.equal(
    advisoryTitle(advisory(), smart),
    'Sectores degradados en SMART (22 reasignados, 14 pendientes)',
  );
  assert.equal(
    advisoryTitle(advisory({code: 'IO_INSTABILITY', severity: 'PRECAUCION'}), smart),
    'Inestabilidad de lectura (P95 235 ms · 2 timeouts)',
  );
  assert.match(advisoryExplanation(advisory()), /sectores inestables/);

  setLocale('en');
  assert.equal(
    advisoryTitle(advisory(), smart),
    'Degraded SMART sectors (22 reallocated, 14 pending)',
  );
  assert.match(advisoryExplanation(advisory()), /unstable sectors/);
});

test('el título del atributo crítico usa los nombres SMART reales', () => {
  setLocale('es');
  const smart = smartTelemetry({
    attributes: [
      {
        id: 194,
        name: 'Temperature_Celsius',
        rawValue: 78,
        normalized: 20,
        threshold: 0,
        status: 'CRITICO',
        unit: '°C',
      },
    ],
  });
  assert.equal(
    advisoryTitle(advisory({code: 'SMART_CRITICAL_ATTRIBUTE'}), smart),
    'Atributo SMART en estado crítico: Temperature_Celsius',
  );
});

test('el aviso de volumen montado se traduce con la letra real', () => {
  setLocale('es');
  const device = {mountPoint: 'D:'} as DiskDevice;
  assert.equal(
    advisoryTitle(
      advisory({code: 'MOUNTED_VOLUME', severity: 'PRECAUCION'}),
      smartTelemetry(),
      device,
    ),
    'Origen montado (D:): posibles escrituras del sistema',
  );

  setLocale('en');
  assert.equal(
    advisoryTitle(
      advisory({code: 'MOUNTED_VOLUME', severity: 'PRECAUCION'}),
      smartTelemetry(),
      device,
    ),
    'Source mounted (D:): the system may write to it',
  );
  assert.match(advisoryExplanation(advisory({code: 'MOUNTED_VOLUME'})), /write blocker|bloqueador/);
});

test('el aviso de errores de interfaz usa los contadores CRC y timeout reales', () => {
  setLocale('es');
  const smart = smartTelemetry({
    attributes: [
      {
        id: 199,
        name: 'UDMA_CRC_Error_Count',
        rawValue: 9,
        normalized: 100,
        threshold: 0,
        status: 'PRECAUCION',
      },
      {
        id: 188,
        name: 'Command_Timeout',
        rawValue: 4,
        normalized: 100,
        threshold: 0,
        status: 'PRECAUCION',
      },
    ],
  });
  const interfaceAdvisory = advisory({
    code: 'INTERFACE_ERRORS',
    severity: 'PRECAUCION',
  });
  assert.equal(
    advisoryTitle(interfaceAdvisory, smart),
    'Errores de interfaz/cable (CRC 9 · timeouts de comando 4)',
  );
  assert.match(advisoryExplanation(interfaceAdvisory), /cable, puerto|puente USB/);

  setLocale('en');
  assert.equal(
    advisoryTitle(interfaceAdvisory, smart),
    'Interface/cable errors (CRC 9 · command timeouts 4)',
  );
  assert.match(advisoryExplanation(interfaceAdvisory), /USB bridge/);
});

test('la recomendación se traduce por su código estable', () => {
  setLocale('es');
  const es = recommendationCopy(report());
  assert.equal(es.headline, 'Recomendado: Imagen profunda con reintentos (Nivel 3) antes de analizar');
  assert.match(es.detail, /sectores pendientes/);

  setLocale('en');
  const en = recommendationCopy(report());
  assert.equal(en.headline, 'Recommended: deep image with retries (Level 3) before analyzing');
  assert.match(en.detail, /Pending sectors/);
});

test('sin código se conserva el texto del motor (sesiones antiguas)', () => {
  setLocale('en');
  const copy = recommendationCopy(
    report({
      recommendationCode: undefined,
      recommendationHeadline: 'Cabecera del motor en español',
      recommendationDetail: 'Detalle del motor en español',
    }),
  );
  assert.deepEqual(copy, {
    headline: 'Cabecera del motor en español',
    detail: 'Detalle del motor en español',
  });
});

test('un código de aviso desconocido conserva el texto del motor', () => {
  setLocale('en');
  const unknown = advisory({
    code: 'NUEVO_AVISO',
    title: 'Título del motor',
    explanation: 'Explicación del motor',
  });
  assert.equal(advisoryTitle(unknown, smartTelemetry()), 'Título del motor');
  assert.equal(advisoryExplanation(unknown), 'Explicación del motor');
});

test('el panel de métodos destaca la ruta y aplica bloqueos duros y suaves', () => {
  // HDD sano: N1 recomendado y todos los métodos disponibles.
  const healthy = recoveryMethods(
    report({
      recommendedRoute: 'LEVEL_1_LOGICAL',
      recommendationCode: 'LOGICAL_OK',
      allowDirectLogicalAnalysis: true,
    }),
    false,
  );
  assert.deepEqual(
    healthy.map((method) => method.id),
    ['logical', 'fast_image', 'deep_image', 'carving', 'lab'],
  );
  assert.equal(healthy.find((method) => method.id === 'logical')?.recommended, true);
  assert.ok(healthy.every((method) => method.enabled));

  // Ruta de imagen: el carving sobre el original queda desaconsejado hasta
  // activar el modo experto.
  const imagingReport = report({
    recommendedRoute: 'LEVEL_2_FAST_IMAGE',
    recommendationCode: 'FAST_IMAGE',
  });
  const locked = recoveryMethods(imagingReport, false);
  assert.equal(locked.find((method) => method.id === 'fast_image')?.recommended, true);
  assert.equal(locked.find((method) => method.id === 'carving')?.softLocked, true);
  assert.equal(locked.find((method) => method.id === 'carving')?.enabled, false);
  const expert = recoveryMethods(imagingReport, true);
  assert.equal(expert.find((method) => method.id === 'carving')?.enabled, true);

  // Parada de seguridad: solo laboratorio, incluso con modo experto activo.
  const labReport = report({
    recommendedRoute: 'LEVEL_5_LAB_REFERRAL',
    recommendationCode: 'LAB_STOP',
    allowDirectLogicalAnalysis: false,
    mechanicalSymptoms: true,
  });
  for (const expertMode of [false, true]) {
    const stopped = recoveryMethods(labReport, expertMode);
    assert.equal(stopped.find((method) => method.id === 'lab')?.recommended, true);
    for (const method of stopped) {
      if (method.id === 'lab') {
        assert.equal(method.enabled, true);
        assert.equal(method.hardLocked, false);
      } else {
        assert.equal(method.enabled, false);
        assert.equal(method.hardLocked, true);
      }
    }
  }
});

test('los presets por intención sugieren un método seguro sin saltarse bloqueos', () => {
  const healthy = report({
    recommendedRoute: 'LEVEL_1_LOGICAL',
    recommendationCode: 'LOGICAL_OK',
    allowDirectLogicalAnalysis: true,
  });
  const healthyMethods = recoveryMethods(healthy, false);
  assert.equal(suggestMethodForIntent(healthy, 'deleted', healthyMethods), 'logical');
  assert.equal(suggestMethodForIntent(healthy, 'noise', healthyMethods), 'lab');
  assert.equal(suggestMethodForIntent(healthy, 'clone', healthyMethods), 'fast_image');
  assert.equal(
    suggestMethodForIntent(healthy, 'not_mounting', healthyMethods),
    'deep_image',
  );

  // Si el triaje ya pide imagen profunda, «solo clonar» respeta esa ruta.
  const deep = report({recommendedRoute: 'LEVEL_3_DEEP_IMAGE'});
  assert.equal(
    suggestMethodForIntent(deep, 'clone', recoveryMethods(deep, false)),
    'deep_image',
  );

  // Con parada de seguridad, cualquier objetivo cae en laboratorio.
  const stopped = report({
    recommendedRoute: 'LEVEL_5_LAB_REFERRAL',
    recommendationCode: 'LAB_STOP',
    allowDirectLogicalAnalysis: false,
    mechanicalSymptoms: true,
  });
  const stoppedMethods = recoveryMethods(stopped, true);
  for (const intent of ['deleted', 'not_mounting', 'noise', 'clone'] as const) {
    assert.equal(suggestMethodForIntent(stopped, intent, stoppedMethods), 'lab');
  }
});

test('el aviso de smartctl se traduce por su código estable', () => {
  setLocale('es');
  const advisorySmartctl = advisory({
    code: 'SMART_SOURCE_SMARTCTL',
    severity: 'NOMINAL',
  });
  assert.equal(
    advisoryTitle(advisorySmartctl, smartTelemetry()),
    'Telemetría SMART obtenida mediante smartctl',
  );
  assert.match(advisoryExplanation(advisorySmartctl), /smartmontools/);

  setLocale('en');
  assert.equal(
    advisoryTitle(advisorySmartctl, smartTelemetry()),
    'SMART telemetry obtained through smartctl',
  );
  assert.match(advisoryExplanation(advisorySmartctl), /smartmontools/);
});
