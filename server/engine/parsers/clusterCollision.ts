import type {RecoveredFileEntry} from '../../../shared/contract.ts';

interface ActiveExtent {
  fileName: string;
  startByte: number;
  endByte: number;
}

/**
 * Compares non-resident data runs of deleted files against all active files on the same partition.
 * When active files reclaim clusters previously held by a deleted file, recovery confidence must
 * be downgraded and the operator informed honestly rather than promising intact recovery.
 */
export function annotateClusterCollisions(files: RecoveredFileEntry[]): {
  overwrittenCount: number;
} {
  const activeByPartition = new Map<number, ActiveExtent[]>();

  for (const f of files) {
    if (f.isDirectory || f.isDeleted || f.isResident || f.dataRuns.length === 0) continue;
    let list = activeByPartition.get(f.partitionIndex);
    if (!list) {
      list = [];
      activeByPartition.set(f.partitionIndex, list);
    }
    for (const run of f.dataRuns) {
      if (run.byteLength <= 0) continue;
      list.push({
        fileName: f.name,
        startByte: run.byteOffset,
        endByte: run.byteOffset + run.byteLength,
      });
    }
  }

  let overwrittenCount = 0;

  for (const f of files) {
    if (!f.isDeleted || f.isDirectory || f.isResident || f.dataRuns.length === 0) continue;
    const activeExtents = activeByPartition.get(f.partitionIndex);
    if (!activeExtents || activeExtents.length === 0) continue;

    let totalDeclaredBytes = 0;
    let overlappedBytes = 0;
    const collidingNames = new Set<string>();

    for (const run of f.dataRuns) {
      if (run.byteLength <= 0) continue;
      const runStart = run.byteOffset;
      const runEnd = run.byteOffset + run.byteLength;
      totalDeclaredBytes += run.byteLength;

      for (const act of activeExtents) {
        const overlapStart = Math.max(runStart, act.startByte);
        const overlapEnd = Math.min(runEnd, act.endByte);
        if (overlapEnd > overlapStart) {
          overlappedBytes += overlapEnd - overlapStart;
          collidingNames.add(act.fileName);
        }
      }
    }

    if (overlappedBytes > 0 && collidingNames.size > 0) {
      overwrittenCount++;
      const namesList = Array.from(collidingNames).slice(0, 3).join(', ');
      const isFullOverwrite = overlappedBytes >= totalDeclaredBytes;

      if (isFullOverwrite) {
        f.recoveryConfidence = 'NULA';
        f.confidenceReason = `Clústeres sobrescritos al 100% por archivo activo (${namesList}); contenido irrecuperable mediante metadatos.`;
      } else if (f.recoveryConfidence === 'ALTA' || f.recoveryConfidence === 'MEDIA') {
        f.recoveryConfidence = 'BAJA';
        f.confidenceReason = `Colisión parcial de clústeres con archivo activo (${namesList}); el archivo recuperado puede contener fragmentos sobrescritos.`;
      }

      f.warnings = [
        ...f.warnings,
        `Colisión de clústeres detectada contra archivo activo: ${namesList}.`,
      ];
    }
  }

  return {overwrittenCount};
}
