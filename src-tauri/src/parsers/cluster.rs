//! Puerto de server/engine/parsers/clusterCollision.ts — colisiones de clústeres
//! entre data runs de archivos borrados y archivos activos de la misma partición.

use serde::{Deserialize, Serialize};
use std::collections::HashMap;

use crate::contract::{RecoveredFileEntry, RecoveryConfidence};

struct ActiveExtent {
    file_name: String,
    start_byte: u64,
    end_byte: u64,
}

/// Valor de retorno de annotateClusterCollisions (TS: { overwrittenCount }).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClusterCollisionReport {
    pub overwritten_count: u64,
}

/// Compara los data runs no residentes de archivos borrados contra todos los archivos
/// activos de la misma partición: cuando archivos activos reclaman clústeres de un
/// borrado, degrada la confianza de recuperación y avisa honestamente al operador.
pub fn annotate_cluster_collisions(files: &mut [RecoveredFileEntry]) -> ClusterCollisionReport {
    let mut active_by_partition: HashMap<i64, Vec<ActiveExtent>> = HashMap::new();

    for f in files.iter() {
        if f.is_directory || f.is_deleted || f.is_resident || f.data_runs.is_empty() {
            continue;
        }
        let list = active_by_partition.entry(f.partition_index).or_default();
        for run in &f.data_runs {
            if run.byte_length == 0 {
                continue;
            }
            list.push(ActiveExtent {
                file_name: f.name.clone(),
                start_byte: run.byte_offset,
                end_byte: run.byte_offset.wrapping_add(run.byte_length),
            });
        }
    }

    let mut overwritten_count: u64 = 0;

    for f in files.iter_mut() {
        if !f.is_deleted || f.is_directory || f.is_resident || f.data_runs.is_empty() {
            continue;
        }
        let active_extents = match active_by_partition.get(&f.partition_index) {
            Some(extents) if !extents.is_empty() => extents,
            _ => continue,
        };

        let mut total_declared_bytes: u64 = 0;
        let mut overlapped_bytes: u64 = 0;
        // Igual que el `Set` de JS: orden de inserción (nombres deterministas).
        let mut colliding_names: Vec<String> = Vec::new();

        for run in &f.data_runs {
            if run.byte_length == 0 {
                continue;
            }
            let run_start = run.byte_offset;
            let run_end = run.byte_offset.wrapping_add(run.byte_length);
            total_declared_bytes = total_declared_bytes.wrapping_add(run.byte_length);

            for act in active_extents {
                let overlap_start = run_start.max(act.start_byte);
                let overlap_end = run_end.min(act.end_byte);
                if overlap_end > overlap_start {
                    overlapped_bytes += overlap_end - overlap_start;
                    if !colliding_names.iter().any(|n| n == &act.file_name) {
                        colliding_names.push(act.file_name.clone());
                    }
                }
            }
        }

        if overlapped_bytes > 0 && !colliding_names.is_empty() {
            overwritten_count += 1;
            let names_list: String = colliding_names
                .iter()
                .take(3)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let is_full_overwrite = overlapped_bytes >= total_declared_bytes;

            if is_full_overwrite {
                f.recovery_confidence = RecoveryConfidence::NULA;
                f.confidence_reason = format!(
                    "Clústeres sobrescritos al 100% por archivo activo ({names_list}); contenido irrecuperable mediante metadatos."
                );
            } else if f.recovery_confidence == RecoveryConfidence::ALTA
                || f.recovery_confidence == RecoveryConfidence::MEDIA
            {
                f.recovery_confidence = RecoveryConfidence::BAJA;
                f.confidence_reason = format!(
                    "Colisión parcial de clústeres con archivo activo ({names_list}); el archivo recuperado puede contener fragmentos sobrescritos."
                );
            }

            f.warnings.push(format!(
                "Colisión de clústeres detectada contra archivo activo: {names_list}."
            ));
        }
    }

    ClusterCollisionReport { overwritten_count }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contract::{DataRunExtent, FilesystemType};

    fn entry(
        name: &str,
        is_deleted: bool,
        runs: Vec<(u64, u64)>,
        confidence: RecoveryConfidence,
    ) -> RecoveredFileEntry {
        RecoveredFileEntry {
            id: None,
            partition_index: 0,
            filesystem_type: FilesystemType::Ntfs,
            record_id: format!("MFT#{name}"),
            parent_record_id: "MFT#5".to_string(),
            name: name.to_string(),
            full_path: format!("/{name}"),
            is_directory: false,
            is_deleted,
            size_bytes: runs.iter().map(|(_, len)| *len).sum(),
            created_utc: None,
            modified_utc: None,
            recovery_confidence: confidence,
            confidence_reason: "inicial".to_string(),
            is_resident: false,
            data_runs: runs
                .into_iter()
                .map(|(offset, length)| DataRunExtent {
                    lcn: 0,
                    cluster_count: 0,
                    byte_offset: offset,
                    byte_length: length,
                    is_sparse: false,
                    is_compressed: false,
                })
                .collect(),
            resident_base64: None,
            warnings: Vec::new(),
            category: None,
            detected_signature_mismatch: None,
        }
    }

    #[test]
    fn full_overwrite_downgrades_to_nula_with_ordered_names() {
        let mut files = vec![
            entry("A", false, vec![(0, 100)], RecoveryConfidence::ALTA),
            entry("B", false, vec![(100, 100)], RecoveryConfidence::ALTA),
            entry(
                "X",
                true,
                vec![(0, 100), (100, 100)],
                RecoveryConfidence::ALTA,
            ),
        ];

        let report = annotate_cluster_collisions(&mut files);
        assert_eq!(report.overwritten_count, 1);
        assert_eq!(files[2].recovery_confidence, RecoveryConfidence::NULA);
        // Mismo orden de inserción que el `Set` del TS (no un HashSet).
        assert!(files[2].confidence_reason.contains("(A, B)"));
        assert_eq!(files[2].warnings.len(), 1);
    }

    #[test]
    fn partial_overlap_downgrades_alta_to_baja() {
        let mut files = vec![
            entry("A", false, vec![(0, 100)], RecoveryConfidence::ALTA),
            entry("B", false, vec![(100, 100)], RecoveryConfidence::ALTA),
            entry("Y", true, vec![(50, 170)], RecoveryConfidence::ALTA),
        ];

        let report = annotate_cluster_collisions(&mut files);
        assert_eq!(report.overwritten_count, 1);
        assert_eq!(files[2].recovery_confidence, RecoveryConfidence::BAJA);
        assert!(files[2].confidence_reason.contains("Colisión parcial"));
    }
}
