//! Puerto de server/engine/systemDrives.ts — enumeración de unidades físicas
//! del sistema y volúmenes montados, SOLO LECTURA.
//!
//! Nota de puerto: el TS original usa `spawnSync('lsblk' ...)` y `spawnSync('df' ...)`
//! con `timeout: 2500` en Linux. En Windows ese par de comandos no existe (los catch
//! del TS devuelven listas vacías). Siguiendo la indicación de la tarea, la
//! enumeración se hace vía PowerShell (`Get-CimInstance Win32_DiskDrive` /
//! `Win32_LogicalDisk`) con `std::process::Command` + timeout (2,5 s en Unix,
//! 6 s en Windows para tolerar WMI en frío), pero el flujo, los formatos de
//! deviceId, los textos en español y los tipos del contrato son 1:1 con el TS.

use std::collections::{HashMap, HashSet};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

#[cfg(windows)]
use std::os::windows::process::CommandExt;

use serde::{Deserialize, Serialize};

use crate::contract::{DeviceInterfaceType, DiskDevice, DiskPartitionInfo, SystemVolumeInfo};

/// `CREATE_NO_WINDOW` (winbase.h). El proceso release es GUI (sin consola); sin
/// este flag cada `powershell.exe` de enumeración abre su propia ventana azul
/// de consola, robando el foco y haciendo que la app parezca bloqueada.
#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Timeout de spawnSync en el TS (ms). En Windows se amplía porque la primera
/// consulta WMI en frío (Get-CimInstance) puede superar los 2,5 s y dejarnos
/// sin unidades; en Unix se mantiene el valor exacto del TS.
const CMD_TIMEOUT_MS: u64 = if cfg!(windows) { 6000 } else { 2500 };

/// Equivalente a la sanitización `/[^a-zA-Z0-9_-]/g → '_'` del TS.
fn sanitize_device_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// Puerto de `mapTransportToInterface(tran)` del TS (mismos includes y orden).
fn map_transport_to_interface(tran: &str) -> DeviceInterfaceType {
    let t = tran.to_lowercase();
    if t.contains("nvme") {
        DeviceInterfaceType::Nvme
    } else if t.contains("usb") {
        DeviceInterfaceType::UsbFlash
    } else if t.contains("mmc") || t.contains("sd") {
        DeviceInterfaceType::SdCard
    } else {
        // sata | ata | scsi | desconocido → SATA_HDD (igual que el TS)
        DeviceInterfaceType::SataHdd
    }
}

/// Refina la interfaz SATA/desconocida con la penalización de búsqueda que
/// expone Windows. Un medio que no incurre en seek penalty es de estado sólido;
/// solo se reclasifica `SataHdd` (que también representa "SATA/desconocido").
/// NVMe/USB/SD ya están identificados por su bus y no se tocan.
fn refine_interface_with_seek_penalty(
    interface: DeviceInterfaceType,
    incurs_seek_penalty: Option<bool>,
) -> DeviceInterfaceType {
    match (interface, incurs_seek_penalty) {
        (DeviceInterfaceType::SataHdd, Some(false)) => DeviceInterfaceType::SataSsd,
        _ => interface,
    }
}

/// Equivalente a `canOpenReadOnly(devPath)` del TS.
fn can_open_read_only(dev_path: &str) -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .open(dev_path)
        .is_ok()
}

/// Tamaño de sector lógico efectivo a partir de la geometría del SO.
///
/// Las unidades 4Kn informan 4096; las 512e y la mayoría de imágenes, 512. Si
/// la consulta falla, 512 es el mínimo histórico del contrato. Asumir 512 en
/// una unidad 4Kn desalinearía GPT, NTFS y los mapas de imagen.
fn logical_sector_size(probed: Option<u64>) -> u64 {
    probed.filter(|size| *size >= 512).unwrap_or(512)
}

/// Primera letra de unidad montada de un disco físico, si existe.
///
/// Windows permite leer el disco completo aunque sus volúmenes estén montados,
/// pero el SO puede escribir metadatos durante la lectura. El triaje usa este
/// dato para avisar de que una imagen tomada así no es coherente.
fn first_mounted_letter(partitions: &[DiskPartitionInfo], disk_number: u64) -> Option<String> {
    partitions
        .iter()
        .filter(|partition| partition.disk_number == disk_number && !partition.is_hidden)
        .find_map(|partition| {
            partition
                .drive_letter
                .as_deref()
                .filter(|letter| !letter.trim().is_empty())
                .map(|letter| format!("{}:", letter.trim_end_matches(':')))
        })
}

/// Equivalente a `spawnSync(cmd, args, {timeout: 2500, encoding: 'utf8',
/// stdio: ['ignore', 'pipe', 'ignore']})`. Devuelve None si el binario no
/// existe, falla o vence el timeout (como el catch del TS).
fn run_command_with_timeout(program: &str, args: &[&str]) -> Option<String> {
    use std::io::Read;
    let mut cmd = Command::new(program);
    cmd.args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    #[cfg(windows)]
    cmd.creation_flags(CREATE_NO_WINDOW);
    let mut child = cmd.spawn().ok()?;
    let deadline = Instant::now() + Duration::from_millis(CMD_TIMEOUT_MS);
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let mut out = String::new();
                if let Some(mut so) = child.stdout.take() {
                    let _ = so.read_to_string(&mut out);
                }
                return if status.success() { Some(out) } else { None };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(_) => return None,
        }
    }
}

/// Lanza el comando de enumeración según plataforma:
/// - Windows: PowerShell (Go-CimInstance via -Command), como pide la tarea.
/// - Unix: los mismos binarios que el TS (lsblk/df).
fn run_enumeration_command(ps: &str, unix_program: &str, unix_args: &[&str]) -> Option<String> {
    if cfg!(windows) {
        run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps],
        )
    } else {
        run_command_with_timeout(unix_program, unix_args)
    }
}

/// Deserializa la salida de `ConvertTo-Json -Compress`, aceptando un único
/// objeto (PowerShell no envuelve arrays de 1 elemento) además de arrays.
fn parse_ps_list(raw: &str) -> Vec<serde_json::Value> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    match serde_json::from_str::<serde_json::Value>(trimmed) {
        Ok(serde_json::Value::Array(items)) => items,
        Ok(item @ serde_json::Value::Object(_)) => vec![item],
        _ => Vec::new(),
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32DiskDrive {
    index: Option<u64>,
    model: Option<String>,
    serial_number: Option<String>,
    size: Option<u64>,
    interface_type: Option<String>,
    media_type: Option<String>,
    // Se usa para distinguir NVMe/USB/SD sin fiarnos del modelo (p. ej. el
    // modelo "SDLF1CRR..." contiene "sd" y se clasificaba como SD_CARD).
    // `rename_all = "PascalCase"` generaría `PnpDeviceId`, pero WMI expone
    // `PNPDeviceID`; sin el rename explícito el campo queda en None.
    #[serde(rename = "PNPDeviceID")]
    pnp_device_id: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32Disk {
    number: Option<u64>,
    bus_type: Option<String>,
    is_boot: Option<bool>,
    is_system: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32Partition {
    disk_number: Option<u64>,
    partition_number: Option<u32>,
    drive_letter: Option<String>,
    #[serde(rename = "Type")]
    partition_type: Option<String>,
    is_system: Option<bool>,
    is_boot: Option<bool>,
    size: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Win32LogicalDisk {
    // OJO: `rename_all = "PascalCase"` convierte `device_id` en `DeviceId`, pero
    // Win32_LogicalDisk expone `DeviceID` (ID en mayúsculas). Sin este rename
    // explícito `device_id` quedaba en `None` y el volumen se descartaba en
    // silencio (`mount_point.is_empty()`), ocultando C:, D:, etc.
    #[serde(rename = "DeviceID")]
    device_id: Option<String>,
    #[serde(rename = "DriveType")]
    drive_type: Option<i64>,
    // Igual: `filesystem` → `Filesystem` no coincide con `FileSystem`.
    #[serde(rename = "FileSystem")]
    filesystem: Option<String>,
    #[serde(rename = "Size")]
    size: Option<u64>,
    #[serde(rename = "FreeSpace")]
    free_space: Option<u64>,
}

/// Resultado completo del puerto (equivalente al objeto de retorno del TS:
/// `{accessibleBlockDevices, systemVolumes}`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SystemDrivesEnumeration {
    pub accessible_block_devices: Vec<DiskDevice>,
    pub system_volumes: Vec<SystemVolumeInfo>,
    /// Rol de cada dispositivo (`os` | `data` | `external`) keyed por
    /// `deviceId`. Permite agrupar y ordenar la interfaz sin heurísticas
    /// frágiles sobre el modelo o el nombre.
    pub disk_roles: HashMap<String, String>,
    /// Particiones detectadas (incluidas las ocultas sin letra de unidad).
    pub partitions: Vec<DiskPartitionInfo>,
}

/// Clasifica un disco físico según `Get-Disk`. El disco que aloja el sistema
/// operativo (`IsSystem`/`IsBoot`) tiene prioridad; después los buses
/// extraíbles; el resto son discos de datos.
fn classify_disk_role(bus_type: &str, is_boot: bool, is_system: bool) -> &'static str {
    if is_system || is_boot {
        return "os";
    }
    match bus_type.trim().to_ascii_lowercase().as_str() {
        "usb" | "sd" | "mmc" | "1394" | "firewire" => "external",
        _ => "data",
    }
}

fn normalize_drive_letter(value: &str) -> String {
    value.trim().trim_end_matches(':').to_ascii_uppercase()
}

/// Enumeración completa (accesibles + volúmenes), igual que el retorno del TS.
pub fn enumerate_system_hardware_drives_full() -> SystemDrivesEnumeration {
    let mut accessible_block_devices: Vec<DiskDevice> = Vec::new();
    let mut system_volumes: Vec<SystemVolumeInfo> = Vec::new();
    let mut disk_roles: HashMap<String, String> = HashMap::new();
    let mut partitions: Vec<DiskPartitionInfo> = Vec::new();

    // Rol por índice de disco (Get-Disk) y letra → disco (Get-Partition).
    // Ambos comandos son de solo lectura y se ejecutan solo en Windows.
    let mut disk_role_by_index: HashMap<u64, &'static str> = HashMap::new();
    let mut letter_to_disk: HashMap<String, u64> = HashMap::new();
    // Discos que alojan el sistema operativo según sus particiones (C: o la
    // partición de arranque), como respaldo si `Get-Disk` no está disponible.
    let mut os_disk_numbers: HashSet<u64> = HashSet::new();
    let system_drive_letter =
        normalize_drive_letter(&std::env::var("SystemDrive").unwrap_or_else(|_| "C:".to_string()));

    if cfg!(windows) {
        let ps_disks =
            "Get-Disk | Select-Object Number,BusType,IsBoot,IsSystem | ConvertTo-Json -Compress";
        if let Some(raw) = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps_disks],
        ) {
            for value in parse_ps_list(&raw) {
                if let Ok(disk) = serde_json::from_value::<Win32Disk>(value) {
                    if let Some(number) = disk.number {
                        let role = classify_disk_role(
                            disk.bus_type.as_deref().unwrap_or(""),
                            disk.is_boot.unwrap_or(false),
                            disk.is_system.unwrap_or(false),
                        );
                        disk_role_by_index.insert(number, role);
                    }
                }
            }
        }

        let ps_partitions = "Get-Partition | Select-Object DiskNumber,PartitionNumber,DriveLetter,Type,IsSystem,IsBoot,Size | ConvertTo-Json -Compress";
        if let Some(raw) = run_command_with_timeout(
            "powershell",
            &["-NoProfile", "-NonInteractive", "-Command", ps_partitions],
        ) {
            for value in parse_ps_list(&raw) {
                if let Ok(part) = serde_json::from_value::<Win32Partition>(value) {
                    let disk_number = part.disk_number.unwrap_or(0);
                    let partition_number = part.partition_number.unwrap_or(0);
                    let drive_letter = part
                        .drive_letter
                        .filter(|letter| !normalize_drive_letter(letter).is_empty());
                    let partition_type = part
                        .partition_type
                        .filter(|kind| !kind.trim().is_empty())
                        .unwrap_or_else(|| "Unknown".to_string());
                    if part.is_boot.unwrap_or(false) {
                        os_disk_numbers.insert(disk_number);
                    }
                    if let Some(letter) = &drive_letter {
                        let normalized = normalize_drive_letter(letter);
                        if normalized == system_drive_letter {
                            os_disk_numbers.insert(disk_number);
                        }
                        letter_to_disk.insert(normalized, disk_number);
                    }
                    partitions.push(DiskPartitionInfo {
                        disk_number,
                        partition_number,
                        is_hidden: drive_letter.is_none(),
                        drive_letter: drive_letter.map(|letter| normalize_drive_letter(&letter)),
                        partition_type,
                        size_bytes: part.size.unwrap_or(0),
                        is_system: part.is_system.unwrap_or(false),
                        is_boot: part.is_boot.unwrap_or(false),
                    });
                }
            }
        }
    }

    // 1. Unidades físicas (en el TS: lsblk -J -b ... sobre /dev/*; aquí:
    //    PowerShell Get-CimInstance Win32_DiskDrive, //.\PhysicalDriveN).
    let ps_drives = "Get-CimInstance Win32_DiskDrive | Select-Object Index,Model,SerialNumber,Size,InterfaceType,MediaType,PNPDeviceID | ConvertTo-Json -Compress";
    if let Some(raw) = run_enumeration_command(
        ps_drives,
        "lsblk",
        &[
            "-J",
            "-b",
            "-o",
            "NAME,KNAME,MODEL,SERIAL,SIZE,TYPE,TRAN,MOUNTPOINT,FSTYPE",
        ],
    ) {
        for blk in parse_ps_list(&raw) {
            let entry: Win32DiskDrive = match serde_json::from_value(blk) {
                Ok(e) => e,
                Err(_) => continue,
            };
            let size_bytes = entry.size.unwrap_or(0);
            let index = entry.index.unwrap_or(0);
            let device_name = format!("PhysicalDrive{index}");
            let dev_path = format!(r"\\.\{device_name}");
            if size_bytes == 0 {
                continue;
            }
            let readable = can_open_read_only(&dev_path);
            if readable {
                let traits = crate::read_only::probe_storage_traits(&dev_path);
                let sector_size = logical_sector_size(traits.sector_size);
                let mount_point = first_mounted_letter(&partitions, index);
                let model = entry
                    .model
                    .as_deref()
                    .map(str::trim)
                    .filter(|m| !m.is_empty())
                    .unwrap_or(dev_path.as_str())
                    .to_string();
                // TS: `blk.serial?.trim() || blk.name || 'SYS-BLK'`; en Windows el
                // nombre equivalente al `name` de lsblk es `PhysicalDriveN`.
                // Clasificamos por PNPDeviceID/InterfaceType, nunca por el modelo
                // (un modelo como "SDLF1CRR..." contiene "sd" y daba SD_CARD).
                let pnp = entry.pnp_device_id.as_deref().unwrap_or("").to_lowercase();
                let iface = entry.interface_type.as_deref().unwrap_or("").to_lowercase();
                let transport = if pnp.contains("nvme") {
                    "nvme"
                } else if pnp.contains("usbstor") || pnp.contains("usb") {
                    "usb"
                } else if pnp.contains("mmc") || iface.contains("mmc") {
                    "mmc"
                } else {
                    "sata"
                };
                let serial_number = entry
                    .serial_number
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string)
                    .unwrap_or_else(|| device_name.clone());
                let device_id = format!("sys-{}", sanitize_device_token(&device_name));
                let interface_type = refine_interface_with_seek_penalty(
                    map_transport_to_interface(transport),
                    traits.incurs_seek_penalty,
                );
                let known_role = disk_role_by_index.get(&index).copied();
                let role = if known_role == Some("os") || os_disk_numbers.contains(&index) {
                    "os"
                } else if transport == "usb" || transport == "mmc" {
                    "external"
                } else {
                    known_role.unwrap_or("data")
                };
                disk_roles.insert(device_id.clone(), role.to_string());
                let role_suffix = match role {
                    "os" => " (Disco del sistema)",
                    "external" => " (Disco externo)",
                    _ => " (Disco de datos)",
                };
                accessible_block_devices.push(DiskDevice {
                    id: None,
                    // Equivalente a `sys-${(kname ?? name).replace(...)}`
                    device_id,
                    display_name: format!("{model}{role_suffix}"),
                    model,
                    serial_number,
                    interface_type,
                    capacity_bytes: size_bytes,
                    sector_size,
                    total_sectors: size_bytes / sector_size,
                    source_path: dev_path.clone(),
                    is_sample_lab_image: false,
                    is_read_only_verified: true,
                    is_system_block_device: Some(true),
                    mount_point,
                    read_only_access_note: Some(
                        "Acceso directo O_RDONLY al dispositivo de bloque del sistema.".to_string(),
                    ),
                    source_sha256: None,
                    description: format!("Dispositivo físico del sistema {dev_path}."),
                });
            } else {
                system_volumes.push(SystemVolumeInfo {
                    id: format!("sysvol-{}", sanitize_device_token(&dev_path)),
                    filesystem: entry.media_type.clone().unwrap_or_else(|| "block".to_string()),
                    mount_point: dev_path.clone(),
                    capacity_bytes: size_bytes,
                    used_bytes: 0,
                    available_bytes: size_bytes,
                    raw_device_path: Some(dev_path.clone()),
                    raw_readable: false,
                    note: if cfg!(windows) {
                        "Unidad física detectada sin permiso de lectura cruda. Ejecuta Zainder Recovery Pro como Administrador para abrir sectores físicos.".to_string()
                    } else {
                        "Bloque del sistema detectado sin permiso de lectura cruda (ejecutar como root/Administrador para abrir sectores físicos).".to_string()
                    },
                });
            }
        }
    }

    // 2. Volúmenes montados (en el TS: df -B1 -P; aquí: PowerShell
    //    Get-CimInstance Win32_LogicalDisk). Mismas comprobaciones de
    //    deduplicación por mount point y mismos textos.
    let ps_volumes = "Get-CimInstance Win32_LogicalDisk | Select-Object DeviceID,DriveType,FileSystem,Size,FreeSpace | ConvertTo-Json -Compress";
    if let Some(df_raw) = run_enumeration_command(ps_volumes, "df", &["-B1", "-P"]) {
        let entries: Vec<Win32LogicalDisk> = parse_ps_list(&df_raw)
            .into_iter()
            .filter_map(|v| serde_json::from_value::<Win32LogicalDisk>(v).ok())
            .collect();

        let mut seen_mounts: std::collections::HashSet<String> = system_volumes
            .iter()
            .map(|v| v.mount_point.clone())
            .collect();

        for entry in entries {
            let total = entry.size.unwrap_or(0);
            let mount_point = entry.device_id.clone().unwrap_or_default();
            if total == 0 || mount_point.is_empty() {
                // equivalente a `if (!Number.isFinite(total) || total <= 0) continue;`
                continue;
            }
            if seen_mounts.contains(&mount_point) {
                continue;
            }
            seen_mounts.insert(mount_point.clone());

            let used = entry
                .free_space
                .map(|free| total.saturating_sub(free))
                .unwrap_or(0);
            let avail = entry.free_space.unwrap_or(0);

            // Equivalente a `fsName.startsWith('/dev/')`: unidad local fija
            // (drive_type 3) → hay dispositivo de bloque crudo asociado.
            let raw_device_path = if entry.drive_type == Some(3) {
                Some(format!(r"\\.\{mount_point}"))
            } else {
                None
            };
            let raw_readable = match &raw_device_path {
                Some(rp) => can_open_read_only(rp),
                None => false,
            };
            let already_listed = accessible_block_devices
                .iter()
                .any(|d| raw_device_path.as_deref() == Some(d.source_path.as_str()));

            let letter = normalize_drive_letter(&mount_point);
            let disk_number = letter_to_disk.get(&letter).copied();
            let role = if letter == system_drive_letter
                || disk_number.is_some_and(|number| os_disk_numbers.contains(&number))
            {
                "os"
            } else {
                disk_number
                    .and_then(|number| disk_role_by_index.get(&number).copied())
                    .unwrap_or("data")
            };
            // Si ya listamos el disco físico completo, no duplicamos cada
            // volumen como si fuera otro disco; queda en la tabla de volúmenes.
            let disk_already_listed = disk_number
                .map(|number| {
                    let id = format!("sys-PhysicalDrive{number}");
                    accessible_block_devices.iter().any(|d| d.device_id == id)
                })
                .unwrap_or(false);

            match raw_device_path {
                Some(dev_path) if raw_readable && !already_listed && !disk_already_listed => {
                    let device_id = format!("sys-{}", sanitize_device_token(&dev_path));
                    let traits = crate::read_only::probe_storage_traits(&dev_path);
                    let sector_size = logical_sector_size(traits.sector_size);
                    let interface_type = if dev_path.contains("nvme") {
                        DeviceInterfaceType::Nvme
                    } else {
                        refine_interface_with_seek_penalty(
                            DeviceInterfaceType::SataHdd,
                            traits.incurs_seek_penalty,
                        )
                    };
                    disk_roles.insert(device_id.clone(), role.to_string());
                    let role_suffix = match role {
                        "os" => " (Volumen del sistema)",
                        "external" => " (Volumen externo)",
                        _ => " (Volumen de datos)",
                    };
                    accessible_block_devices.push(DiskDevice {
                        id: None,
                        device_id,
                        display_name: format!("{mount_point}{role_suffix}"),
                        model: format!("Volumen ({dev_path})"),
                        serial_number: mount_point.clone(),
                        interface_type,
                        capacity_bytes: total,
                        sector_size,
                        total_sectors: total / sector_size,
                        source_path: dev_path,
                        is_sample_lab_image: false,
                        is_read_only_verified: true,
                        is_system_block_device: Some(true),
                        mount_point: Some(mount_point.clone()),
                        read_only_access_note: Some(
                            "Acceso directo O_RDONLY habilitado.".to_string(),
                        ),
                        source_sha256: None,
                        description: format!("Dispositivo montado en {mount_point}."),
                    });
                }
                other => {
                    // TS: `note` depende de `isBlockPath` (dispositivo /dev/*),
                    // no de si la apertura O_RDONLY funcionó.
                    let is_block_path = other.is_some();
                    let note = if raw_readable {
                        "Volumen ya representado por su disco físico; se muestra como referencia."
                            .to_string()
                    } else if is_block_path {
                        if cfg!(windows) {
                            "Requiere Administrador para abrir el volumen crudo (\\\\.\\X:)."
                                .to_string()
                        } else {
                            "Permiso de bloque crudo requerido (O_RDONLY en /dev/*).".to_string()
                        }
                    } else {
                        "Sistema de archivos virtual/contenedor (sin dispositivo de bloque físico expuesto; carga una imagen .img/.dd/.raw/.vhd para inspección sectorial).".to_string()
                    };
                    system_volumes.push(SystemVolumeInfo {
                        id: format!(
                            "mount-{}",
                            if mount_point.is_empty() {
                                "root".to_string()
                            } else {
                                sanitize_device_token(&mount_point)
                            }
                        ),
                        filesystem: entry.filesystem.clone().unwrap_or_default(),
                        mount_point,
                        capacity_bytes: total,
                        used_bytes: used,
                        available_bytes: avail,
                        raw_device_path: other,
                        raw_readable,
                        note,
                    });
                }
            }
        }
    }

    SystemDrivesEnumeration {
        accessible_block_devices,
        system_volumes,
        disk_roles,
        partitions,
    }
}

/// FIRMA OBLIGATORIA (SPEC): lista de dispositivos físicos accesibles.
#[allow(dead_code)] // firma del SPEC; los handlers usan la variante _full
pub fn enumerate_system_hardware_drives() -> Vec<DiskDevice> {
    enumerate_system_hardware_drives_full().accessible_block_devices
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_disk_roles_for_os_data_and_external() {
        assert_eq!(classify_disk_role("NVMe", true, true), "os");
        assert_eq!(classify_disk_role("RAID", false, false), "data");
        assert_eq!(classify_disk_role("SATA", false, false), "data");
        assert_eq!(classify_disk_role("USB", false, false), "external");
        assert_eq!(classify_disk_role("SD", false, false), "external");
        // El disco del sistema tiene prioridad aunque el bus sea extraíble.
        assert_eq!(classify_disk_role("USB", true, false), "os");
    }

    #[test]
    fn normalizes_drive_letters() {
        assert_eq!(normalize_drive_letter("C:"), "C");
        assert_eq!(normalize_drive_letter(" d "), "D");
        assert_eq!(normalize_drive_letter(""), "");
    }

    #[test]
    fn sector_size_uses_reported_geometry_and_falls_back_to_512() {
        // 4Kn: Windows informa 4096 y no debe asumirse 512.
        assert_eq!(logical_sector_size(Some(4096)), 4096);
        assert_eq!(logical_sector_size(Some(512)), 512);
        // Geometrías inválidas o consultas fallidas → mínimo del contrato.
        assert_eq!(logical_sector_size(Some(0)), 512);
        assert_eq!(logical_sector_size(Some(256)), 512);
        assert_eq!(logical_sector_size(None), 512);
    }

    #[test]
    fn first_mounted_letter_skips_hidden_and_other_disks() {
        let partitions = vec![
            DiskPartitionInfo {
                disk_number: 1,
                partition_number: 1,
                drive_letter: None,
                partition_type: "System".to_string(),
                size_bytes: 100,
                is_system: true,
                is_boot: false,
                is_hidden: false,
            },
            DiskPartitionInfo {
                disk_number: 1,
                partition_number: 2,
                drive_letter: Some("D".to_string()),
                partition_type: "Basic".to_string(),
                size_bytes: 200,
                is_system: false,
                is_boot: true,
                is_hidden: false,
            },
            DiskPartitionInfo {
                disk_number: 2,
                partition_number: 1,
                drive_letter: Some("E".to_string()),
                partition_type: "Basic".to_string(),
                is_hidden: false,
                size_bytes: 300,
                is_system: false,
                is_boot: false,
            },
        ];
        assert_eq!(first_mounted_letter(&partitions, 1).as_deref(), Some("D:"));
        assert_eq!(first_mounted_letter(&partitions, 2).as_deref(), Some("E:"));
        assert_eq!(first_mounted_letter(&partitions, 3), None);
    }

    #[test]
    fn win32_partition_deserializes_hidden_and_lettered_partitions() {
        let raw = r#"[
            {"DiskNumber":0,"PartitionNumber":1,"DriveLetter":null,"Type":"System","IsSystem":true,"IsBoot":false,"Size":272629760},
            {"DiskNumber":0,"PartitionNumber":3,"DriveLetter":"C","Type":"Basic","IsSystem":false,"IsBoot":true,"Size":1022939365376}
        ]"#;
        let parts: Vec<Win32Partition> = parse_ps_list(raw)
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].disk_number, Some(0));
        assert_eq!(parts[0].partition_type.as_deref(), Some("System"));
        assert!(parts[0].drive_letter.is_none());
        assert_eq!(parts[1].drive_letter.as_deref(), Some("C"));
        assert_eq!(parts[1].is_boot, Some(true));
    }

    #[test]
    fn sanitize_device_token_matches_ts_regex() {
        // `/[^a-zA-Z0-9_-]/g → '_'`
        assert_eq!(sanitize_device_token("/dev/sda1"), "_dev_sda1");
        assert_eq!(sanitize_device_token("C:"), "C_");
        assert_eq!(sanitize_device_token("a b.c"), "a_b_c");
        assert_eq!(sanitize_device_token("ok_name-1"), "ok_name-1");
    }

    #[test]
    fn win32_disk_drive_deserializes_pnp_device_id() {
        // Regresión: `rename_all = "PascalCase"` generaba `PnpDeviceId`, pero
        // WMI expone `PNPDeviceID` (mayúsculas), impidiendo detectar NVMe/USB.
        let raw = r#"[{"Index":0,"Model":"INTEL SSDPEKNW010T8H","SerialNumber":"S","Size":1024203640320,"InterfaceType":"SCSI","MediaType":"Fixed hard disk media","PNPDeviceID":"SCSI\\DISK&VEN_NVME&PROD_INTEL_SSDPEKNW01\\5&3B7BB9CC&0&000000"}]"#;
        let list = parse_ps_list(raw);
        assert_eq!(list.len(), 1);
        let disk: Win32DiskDrive = serde_json::from_value(list[0].clone()).expect("disk drive");
        assert_eq!(disk.index, Some(0));
        assert!(disk
            .pnp_device_id
            .as_deref()
            .unwrap_or("")
            .to_lowercase()
            .contains("nvme"));
    }

    #[test]
    fn win32_logical_disk_deserializes_device_id_and_file_system() {
        // Regresión: `rename_all = "PascalCase"` generaba `DeviceId`, pero WMI
        // expone `DeviceID`; el campo quedaba en None y se perdían C:, D:, etc.
        let raw = r#"[{"DeviceID":"C:","DriveType":3,"FileSystem":"NTFS","Size":1022939361280,"FreeSpace":724245479424}]"#;
        let list = parse_ps_list(raw);
        assert_eq!(list.len(), 1);
        let disk: Win32LogicalDisk = serde_json::from_value(list[0].clone()).expect("logical disk");
        assert_eq!(disk.device_id.as_deref(), Some("C:"));
        assert_eq!(disk.drive_type, Some(3));
        assert_eq!(disk.filesystem.as_deref(), Some("NTFS"));
        assert_eq!(disk.size, Some(1022939361280));
        assert_eq!(disk.free_space, Some(724245479424));
    }

    #[test]
    fn transport_mapping_matches_ts_order() {
        assert_eq!(
            map_transport_to_interface("nvme"),
            DeviceInterfaceType::Nvme
        );
        assert_eq!(
            map_transport_to_interface("USB"),
            DeviceInterfaceType::UsbFlash
        );
        assert_eq!(
            map_transport_to_interface("mmcblk0"),
            DeviceInterfaceType::SdCard
        );
        assert_eq!(
            map_transport_to_interface("sd card reader"),
            DeviceInterfaceType::SdCard
        );
        assert_eq!(
            map_transport_to_interface("sata"),
            DeviceInterfaceType::SataHdd
        );
        assert_eq!(
            map_transport_to_interface("ata"),
            DeviceInterfaceType::SataHdd
        );
        assert_eq!(
            map_transport_to_interface("SCSI"),
            DeviceInterfaceType::SataHdd
        );
        // Desconocido → SATA_HDD (igual que el TS).
        assert_eq!(map_transport_to_interface(""), DeviceInterfaceType::SataHdd);
    }

    #[test]
    fn seek_penalty_refines_only_sata_unknown_devices() {
        // Sin penalización de búsqueda = estado sólido; SATA/desconocido pasa a
        // SATA_SSD. Un HDD real (true) y una consulta fallida (None) se quedan
        // como estaban.
        assert_eq!(
            refine_interface_with_seek_penalty(DeviceInterfaceType::SataHdd, Some(false)),
            DeviceInterfaceType::SataSsd
        );
        assert_eq!(
            refine_interface_with_seek_penalty(DeviceInterfaceType::SataHdd, Some(true)),
            DeviceInterfaceType::SataHdd
        );
        assert_eq!(
            refine_interface_with_seek_penalty(DeviceInterfaceType::SataHdd, None),
            DeviceInterfaceType::SataHdd
        );
        // NVMe/USB/SD ya están identificados por el bus: nunca se reclasifican.
        for interface in [
            DeviceInterfaceType::Nvme,
            DeviceInterfaceType::UsbFlash,
            DeviceInterfaceType::SdCard,
        ] {
            assert_eq!(
                refine_interface_with_seek_penalty(interface, Some(false)),
                interface
            );
            assert_eq!(
                refine_interface_with_seek_penalty(interface, Some(true)),
                interface
            );
        }
    }
}
