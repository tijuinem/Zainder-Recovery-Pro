import {spawnSync} from 'node:child_process';
import fs from 'node:fs';
import type {DeviceInterfaceType, DiskDevice, SystemVolumeInfo} from '../../shared/contract.ts';

interface LsblkEntry {
  name?: string;
  kname?: string;
  model?: string | null;
  serial?: string | null;
  size?: number | string | null;
  type?: string;
  tran?: string | null;
  mountpoint?: string | null;
  fstype?: string | null;
}

function mapTransportToInterface(tran?: string | null): DeviceInterfaceType {
  const t = String(tran ?? '').toLowerCase();
  if (t.includes('nvme')) return 'NVME';
  if (t.includes('usb')) return 'USB_FLASH';
  if (t.includes('mmc') || t.includes('sd')) return 'SD_CARD';
  if (t.includes('sata') || t.includes('ata') || t.includes('scsi')) return 'SATA_HDD';
  return 'SATA_HDD';
}

function canOpenReadOnly(devPath: string): boolean {
  try {
    const fd = fs.openSync(devPath, 'r');
    fs.closeSync(fd);
    return true;
  } catch {
    return false;
  }
}

export function enumerateSystemHardwareDrives(): {
  accessibleBlockDevices: DiskDevice[];
  systemVolumes: SystemVolumeInfo[];
} {
  const accessibleBlockDevices: DiskDevice[] = [];
  const systemVolumes: SystemVolumeInfo[] = [];

  // 1. Query lsblk on Linux hosts for real physical disks and partitions
  try {
    const res = spawnSync(
      'lsblk',
      ['-J', '-b', '-o', 'NAME,KNAME,MODEL,SERIAL,SIZE,TYPE,TRAN,MOUNTPOINT,FSTYPE'],
      {timeout: 2500, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore']},
    );
    const raw = res.stdout?.trim();
    if (raw) {
      const parsed = JSON.parse(raw) as {blockdevices?: LsblkEntry[]};
      const list = parsed.blockdevices ?? [];
      for (const blk of list) {
        const sizeBytes = Number(blk.size ?? 0);
        const devPath = blk.kname ? `/dev/${blk.kname}` : blk.name ? `/dev/${blk.name}` : '';
        if (!devPath || sizeBytes <= 0) continue;
        const readable = canOpenReadOnly(devPath);
        if (readable) {
          accessibleBlockDevices.push({
            deviceId: `sys-${(blk.kname ?? blk.name ?? 'blk').replace(/[^a-zA-Z0-9_-]/g, '_')}`,
            displayName: `${blk.model?.trim() || devPath} (Unidad del sistema)`,
            model: blk.model?.trim() || devPath,
            serialNumber: blk.serial?.trim() || blk.name || 'SYS-BLK',
            interfaceType: mapTransportToInterface(blk.tran),
            capacityBytes: sizeBytes,
            sectorSize: 512,
            totalSectors: Math.floor(sizeBytes / 512),
            sourcePath: devPath,
            isSampleLabImage: false,
            isReadOnlyVerified: true,
            isSystemBlockDevice: true,
            mountPoint: blk.mountpoint ?? undefined,
            readOnlyAccessNote: 'Acceso directo O_RDONLY al dispositivo de bloque del sistema.',
            description: `Dispositivo físico del sistema ${devPath}${blk.fstype ? ` (${blk.fstype})` : ''}.`,
          });
        } else {
          systemVolumes.push({
            id: `sysvol-${devPath.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
            filesystem: blk.fstype ?? blk.type ?? 'block',
            mountPoint: blk.mountpoint ?? devPath,
            capacityBytes: sizeBytes,
            usedBytes: 0,
            availableBytes: sizeBytes,
            rawDevicePath: devPath,
            rawReadable: false,
            note: 'Bloque del sistema detectado sin permiso de lectura cruda (ejecutar como root/Administrador para abrir sectores físicos).',
          });
        }
      }
    }
  } catch {
    // lsblk unavailable or unsupported platform; fall through to df
  }

  // 2. Enumerate mounted filesystems via df -B1 -P (using spawnSync so partial mount warnings do not drop valid lines)
  try {
    const dfRes = spawnSync('df', ['-B1', '-P'], {
      timeout: 2500,
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    const dfRaw = dfRes.stdout ?? '';
    const lines = dfRaw.split(/\r?\n/).slice(1);
    const seenMounts = new Set<string>(systemVolumes.map((v) => v.mountPoint));
    for (const line of lines) {
      const parts = line.trim().split(/\s+/);
      if (parts.length < 6) continue;
      const fsName = parts[0];
      const total = Number(parts[1]);
      const used = Number(parts[2]);
      const avail = Number(parts[3]);
      const mountPoint = parts.slice(5).join(' ');
      if (!Number.isFinite(total) || total <= 0) continue;
      if (seenMounts.has(mountPoint)) continue;
      seenMounts.add(mountPoint);

      const isBlockPath = fsName.startsWith('/dev/');
      const rawReadable = isBlockPath ? canOpenReadOnly(fsName) : false;

      if (isBlockPath && rawReadable && !accessibleBlockDevices.some((d) => d.sourcePath === fsName)) {
        accessibleBlockDevices.push({
          deviceId: `sys-${fsName.replace(/[^a-zA-Z0-9_-]/g, '_')}`,
          displayName: `${fsName} (${mountPoint})`,
          model: `Volumen del sistema (${fsName})`,
          serialNumber: fsName,
          interfaceType: fsName.includes('nvme') ? 'NVME' : 'SATA_HDD',
          capacityBytes: total,
          sectorSize: 512,
          totalSectors: Math.floor(total / 512),
          sourcePath: fsName,
          isSampleLabImage: false,
          isReadOnlyVerified: true,
          isSystemBlockDevice: true,
          mountPoint,
          readOnlyAccessNote: 'Acceso directo O_RDONLY habilitado.',
          description: `Dispositivo montado en ${mountPoint}.`,
        });
      } else {
        systemVolumes.push({
          id: `mount-${mountPoint.replace(/[^a-zA-Z0-9_-]/g, '_') || 'root'}`,
          filesystem: fsName,
          mountPoint,
          capacityBytes: total,
          usedBytes: Number.isFinite(used) ? used : 0,
          availableBytes: Number.isFinite(avail) ? avail : 0,
          rawDevicePath: isBlockPath ? fsName : undefined,
          rawReadable,
          note: isBlockPath
            ? 'Permiso de bloque crudo requerido (O_RDONLY en /dev/*).'
            : 'Sistema de archivos virtual/contenedor (sin dispositivo de bloque físico expuesto; carga una imagen .img/.dd/.raw/.vhd para inspección sectorial).',
        });
      }
    }
  } catch {
    // Ignore if df is unavailable
  }

  return {accessibleBlockDevices, systemVolumes};
}
