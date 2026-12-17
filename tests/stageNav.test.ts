import assert from 'node:assert/strict';
import test from 'node:test';
import {buildStageNavItems} from '../src/stageNav.ts';

const healthy = {
  recommendedRoute: 'LEVEL_1_LOGICAL',
  allowDirectLogicalAnalysis: true,
  partitions: 1,
  hasImage: false,
  carvedFiles: 0,
  hasLabReferral: false,
} as const;

test('la tira de etapas marca la vista actual y la recomendación', () => {
  const items = buildStageNavItems({...healthy, stage: 'explorer'});

  assert.deepEqual(
    items.map((item) => item.target),
    ['triage', 'explorer', 'imaging', 'carving', 'lab_referral'],
  );
  assert.equal(items.find((item) => item.target === 'triage')?.state, 'done');
  assert.equal(items.find((item) => item.target === 'explorer')?.state, 'current');
  assert.equal(items.find((item) => item.target === 'imaging')?.state, 'available');
  assert.equal(items.find((item) => item.target === 'carving')?.state, 'available');
  assert.equal(items.find((item) => item.target === 'lab_referral')?.state, 'available');

  // La vista de imaging cubre N2 y N3: la etiqueta debe decirlo.
  const imaging = items.find((item) => item.target === 'imaging');
  assert.equal(imaging?.level, 2);
  assert.equal(imaging?.levelLabelKey, 'stageNav.levels23');
});

test('lo ya producido se marca como completado sin ocultar la etapa actual', () => {
  const items = buildStageNavItems({
    ...healthy,
    stage: 'carving',
    partitions: 2,
    hasImage: true,
    carvedFiles: 5,
    hasLabReferral: true,
  });

  assert.equal(items.find((item) => item.target === 'explorer')?.state, 'done');
  assert.equal(items.find((item) => item.target === 'imaging')?.state, 'done');
  assert.equal(items.find((item) => item.target === 'carving')?.state, 'current');
  assert.equal(items.find((item) => item.target === 'lab_referral')?.state, 'done');
});

test('el bloqueo duro deshabilita N1–N4 y deja solo el laboratorio', () => {
  const items = buildStageNavItems({
    ...healthy,
    stage: 'lab_referral',
    recommendedRoute: 'LEVEL_5_LAB_REFERRAL',
    allowDirectLogicalAnalysis: false,
  });

  for (const item of items) {
    if (item.target === 'triage') {
      assert.equal(item.state, 'done');
    } else if (item.target === 'lab_referral') {
      assert.equal(item.state, 'current');
    } else {
      assert.equal(item.state, 'blocked', `${item.target} debería estar bloqueado`);
    }
  }
});

test('la recomendación no bloquea por sí misma; solo el triaje lo hace', () => {
  const items = buildStageNavItems({
    ...healthy,
    stage: 'explorer',
    recommendedRoute: 'LEVEL_5_LAB_REFERRAL',
  });

  assert.equal(items.find((item) => item.target === 'lab_referral')?.state, 'recommended');
  assert.equal(items.find((item) => item.target === 'imaging')?.state, 'available');
  assert.equal(items.find((item) => item.target === 'carving')?.state, 'available');
});

test('imaging se recomienda también cuando la ruta pide imagen profunda', () => {
  const items = buildStageNavItems({
    ...healthy,
    stage: 'triage',
    recommendedRoute: 'LEVEL_3_DEEP_IMAGE',
  });

  assert.equal(items.find((item) => item.target === 'imaging')?.state, 'recommended');
  assert.equal(items.find((item) => item.target === 'triage')?.state, 'current');
});
