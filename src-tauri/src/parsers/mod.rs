pub mod allocation;
pub mod cluster;
pub mod deep;
pub mod fat;
pub mod ntfs;
pub mod partitions;

/// Mapa de asignación de un volumen: rangos de bytes asignados (absolutos) y
/// avisos de parseo. Se usa para restringir el carving al espacio libre.
#[derive(Debug, Clone, Default)]
pub struct AllocationMapResult {
    pub ranges: Vec<(u64, u64)>,
    pub warnings: Vec<String>,
}

#[cfg(test)]
mod fuzz_tests;
