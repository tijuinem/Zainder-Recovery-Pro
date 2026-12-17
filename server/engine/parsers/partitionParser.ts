import type {FilesystemType, PartitionInfo} from '../../../shared/contract.ts';
import type {ReadOnlyBlockDevice} from '../readOnlyDevice.ts';

const MAX_EBR_CHAIN = 64;
const MAX_GPT_ENTRIES = 256;

const MBR_TYPE_NAMES: Record<number, string> = {
  0x01: 'FAT12',
  0x04: 'FAT16 (<32MB)',
  0x05: 'Extendida CHS',
  0x06: 'FAT16B',
  0x07: 'NTFS / exFAT / HPFS',
  0x0b: 'FAT32 CHS',
  0x0c: 'FAT32 LBA',
  0x0e: 'FAT16 LBA',
  0x0f: 'Extendida LBA',
  0x82: 'Linux Swap',
  0x83: 'Linux Native',
  0xee: 'GPT Protective MBR',
  0xef: 'EFI System Partition',
};

const GPT_GUID_NAMES: Record<string, string> = {
  'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7': 'Microsoft Basic Data (NTFS/FAT32/exFAT)',
  'C12A7328-F81F-11D2-BA4B-00A0C93EC93B': 'EFI System Partition (ESP)',
  'E3C9E316-0B5C-4DB8-817D-F92DF00215AE': 'Microsoft Reserved (MSR)',
  'DE94BBA4-06D1-4D40-A16A-BFD50179D6AC': 'Windows Recovery Environment',
  '0FC63DAF-8483-4772-8E79-3D69D8477DE4': 'Linux Filesystem Data',
};

function crc32(buf: Buffer): number {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let bit = 0; bit < 8; bit++) {
      crc = (crc >>> 1) ^ (crc & 1 ? 0xedb88320 : 0);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function formatGuid(buf: Buffer): string {
  if (buf.length < 16) return '00000000-0000-0000-0000-000000000000';
  const d1 = buf.readUInt32LE(0).toString(16).padStart(8, '0');
  const d2 = buf.readUInt16LE(4).toString(16).padStart(4, '0');
  const d3 = buf.readUInt16LE(6).toString(16).padStart(4, '0');
  const d4 = buf.subarray(8, 10).toString('hex');
  const d5 = buf.subarray(10, 16).toString('hex');
  return `${d1}-${d2}-${d3}-${d4}-${d5}`.toUpperCase();
}

function decodeUtf16LeTrimmed(buf: Buffer): string {
  const text = buf.toString('utf16le');
  const nulIdx = text.indexOf('\u0000');
  return (nulIdx >= 0 ? text.slice(0, nulIdx) : text).trim();
}

export function probeFilesystemSignature(
  device: ReadOnlyBlockDevice,
  startLba: number,
): {
  filesystemType: FilesystemType;
  volumeLabel: string;
  isEncrypted: boolean;
  warnings: string[];
  volumeGeometry?: PartitionInfo['volumeGeometry'];
} {
  const warnings: string[] = [];
  const vbr = device.readSectors(startLba, 1, 'PROBE_VBR', 1);
  if (vbr.length < 512) {
    return {
      filesystemType: 'RAW',
      volumeLabel: '',
      isEncrypted: false,
      warnings: ['No se pudo leer el sector de arranque del volumen (<512 bytes).'],
    };
  }

  const oem = vbr.subarray(3, 11).toString('ascii');
  if (oem === '-FVE-FS-') {
    return {
      filesystemType: 'BITLOCKER',
      volumeLabel: 'Volumen BitLocker Cifrado',
      isEncrypted: true,
      warnings: ['Cifrado BitLocker detectado (-FVE-FS-). Sin clave de recuperación no es posible listar metadatos internos.'],
    };
  }

  if (oem === 'NTFS    ') {
    const bps = vbr.readUInt16LE(11);
    const spc = vbr[13];
    const mftLcn = Number(vbr.readBigUInt64LE(48));
    const validGeom = [512, 1024, 2048, 4096].includes(bps) && spc > 0 && (spc & (spc - 1)) === 0;
    const metadataStartLba =
      validGeom && Number.isSafeInteger(startLba + mftLcn * spc) && startLba + mftLcn * spc < device.totalSectors
        ? startLba + mftLcn * spc
        : undefined;
    return {
      filesystemType: 'NTFS',
      volumeLabel: 'Volumen NTFS',
      isEncrypted: false,
      warnings,
      volumeGeometry: validGeom
        ? {
            bytesPerSector: bps,
            sectorsPerCluster: spc,
            bytesPerCluster: bps * spc,
            metadataStartLba,
            metadataLabel: metadataStartLba !== undefined ? '$MFT' : undefined,
          }
        : undefined,
    };
  }

  if (oem === 'EXFAT   ') {
    const bpsShift = vbr[108];
    const spcShift = vbr[109];
    const fatOffsetSectors = vbr.readUInt32LE(80);
    const validGeom = bpsShift >= 9 && bpsShift <= 12 && spcShift <= 25;
    const bps = validGeom ? 1 << bpsShift : 512;
    const spc = validGeom ? 1 << spcShift : 1;
    const metadataStartLba =
      validGeom && startLba + fatOffsetSectors < device.totalSectors
        ? startLba + fatOffsetSectors
        : undefined;
    return {
      filesystemType: 'EXFAT',
      volumeLabel: 'Volumen exFAT',
      isEncrypted: false,
      warnings,
      volumeGeometry: validGeom
        ? {
            bytesPerSector: bps,
            sectorsPerCluster: spc,
            bytesPerCluster: bps * spc,
            metadataStartLba,
            metadataLabel: metadataStartLba !== undefined ? 'FAT exFAT' : undefined,
          }
        : undefined,
    };
  }

  const fat32Sig = vbr.subarray(82, 90).toString('ascii');
  if (fat32Sig === 'FAT32   ') {
    const label = vbr.subarray(71, 82).toString('ascii').trim();
    const bps = vbr.readUInt16LE(11);
    const spc = vbr[13];
    const reserved = vbr.readUInt16LE(14);
    const validGeom = [512, 1024, 2048, 4096].includes(bps) && spc > 0;
    const metadataStartLba =
      validGeom && startLba + reserved < device.totalSectors ? startLba + reserved : undefined;
    return {
      filesystemType: 'FAT32',
      volumeLabel: label && label !== 'NO NAME' ? label : 'Volumen FAT32',
      isEncrypted: false,
      warnings,
      volumeGeometry: validGeom
        ? {
            bytesPerSector: bps,
            sectorsPerCluster: spc,
            bytesPerCluster: bps * spc,
            metadataStartLba,
            metadataLabel: metadataStartLba !== undefined ? 'FAT1' : undefined,
          }
        : undefined,
    };
  }

  return {
    filesystemType: 'RAW',
    volumeLabel: 'Sin firma reconocida',
    isEncrypted: false,
    warnings: ['Sector de arranque sin firma NTFS/FAT32/exFAT/-FVE-FS-.'],
  };
}

export function parsePartitions(device: ReadOnlyBlockDevice): {
  partitions: PartitionInfo[];
  warnings: string[];
} {
  const warnings: string[] = [];
  const partitions: PartitionInfo[] = [];

  const mbr = device.readSectors(0, 1, 'READ_MBR_LBA0', 1);
  if (mbr.length < 512) {
    warnings.push('No se pudo leer el sector 0 (MBR). Dispositivo demasiado pequeño o ilegible.');
    return {partitions, warnings};
  }

  const sig = mbr.readUInt16LE(510);
  const oem = mbr.subarray(3, 11).toString('ascii');
  const fat32Sig = mbr.subarray(82, 90).toString('ascii');
  const hasDirectVbrOem =
    oem === 'NTFS    ' || oem === 'EXFAT   ' || oem === '-FVE-FS-' || fat32Sig === 'FAT32   ';

  if (sig !== 0xaa55 || hasDirectVbrOem) {
    // Check if superfloppy (direct VBR at LBA 0, with or without 0xAA55 boot signature)
    const directProbe = probeFilesystemSignature(device, 0);
    if (directProbe.filesystemType !== 'RAW') {
      partitions.push({
        partitionIndex: 0,
        scheme: 'SUPERFLOPPY',
        startLba: 0,
        sectorCount: device.totalSectors,
        sizeBytes: device.sizeBytes,
        typeCode: 'DIRECT_VBR',
        typeDescription: 'Volumen sin tabla de particiones (Superfloppy)',
        filesystemType: directProbe.filesystemType,
        volumeLabel: directProbe.volumeLabel,
        isBootable: false,
        isEncrypted: directProbe.isEncrypted,
        parseWarnings: directProbe.warnings,
        volumeGeometry: directProbe.volumeGeometry,
      });
      return {partitions, warnings};
    }
    if (sig !== 0xaa55) {
      warnings.push(`Firma MBR inválida en LBA 0 (esperado 0x55AA, encontrado 0x${sig.toString(16).toUpperCase()}).`);
      return {partitions, warnings};
    }
  }

  // Inspect 4 primary MBR entries
  let hasProtectiveGpt = false;
  const mbrEntries: Array<{
    bootable: boolean;
    type: number;
    startLba: number;
    sectorCount: number;
  }> = [];

  for (let i = 0; i < 4; i++) {
    const off = 446 + i * 16;
    const bootFlag = mbr[off];
    const partType = mbr[off + 4];
    const startLba = mbr.readUInt32LE(off + 8);
    const sectorCount = mbr.readUInt32LE(off + 12);
    if (partType === 0 || sectorCount === 0) continue;
    if (partType === 0xee) hasProtectiveGpt = true;
    mbrEntries.push({
      bootable: bootFlag === 0x80,
      type: partType,
      startLba,
      sectorCount,
    });
  }

  // Try GPT if protective MBR present or LBA 1 starts with 'EFI PART'
  const gptHeader = device.readSectors(1, 1, 'READ_GPT_HEADER_LBA1', 1);
  if (hasProtectiveGpt || (gptHeader.length >= 92 && gptHeader.subarray(0, 8).toString('ascii') === 'EFI PART')) {
    const gptResult = parseGpt(device, gptHeader);
    if (gptResult.partitions.length > 0) {
      return {
        partitions: gptResult.partitions,
        warnings: [...warnings, ...gptResult.warnings],
      };
    }
    warnings.push(...gptResult.warnings);
  }

  // Otherwise parse MBR + EBR chain safely
  let idx = 0;
  for (const entry of mbrEntries) {
    if (entry.type === 0x05 || entry.type === 0x0f) {
      const ebrParts = parseEbrChain(device, entry.startLba, idx);
      partitions.push(...ebrParts.partitions);
      warnings.push(...ebrParts.warnings);
      idx += ebrParts.partitions.length;
      continue;
    }

    const partWarnings: string[] = [];
    if (entry.startLba + entry.sectorCount > device.totalSectors) {
      partWarnings.push(
        `La partición excede la capacidad total (${entry.startLba + entry.sectorCount} > ${device.totalSectors} sectores).`,
      );
    }
    const probe = probeFilesystemSignature(device, entry.startLba);
    partitions.push({
      partitionIndex: idx++,
      scheme: 'MBR',
      startLba: entry.startLba,
      sectorCount: entry.sectorCount,
      sizeBytes: entry.sectorCount * device.sectorSize,
      typeCode: `0x${entry.type.toString(16).toUpperCase().padStart(2, '0')}`,
      typeDescription: MBR_TYPE_NAMES[entry.type] ?? 'Tipo MBR desconocido',
      filesystemType: probe.filesystemType,
      volumeLabel: probe.volumeLabel,
      isBootable: entry.bootable,
      isEncrypted: probe.isEncrypted,
      parseWarnings: [...partWarnings, ...probe.warnings],
      volumeGeometry: probe.volumeGeometry,
    });
  }

  return {partitions, warnings};
}

function parseEbrChain(
  device: ReadOnlyBlockDevice,
  extendedBaseLba: number,
  startingIndex: number,
): {partitions: PartitionInfo[]; warnings: string[]} {
  const partitions: PartitionInfo[] = [];
  const warnings: string[] = [];
  const visited = new Set<number>();

  let currentEbrLba = extendedBaseLba;
  let steps = 0;

  while (currentEbrLba > 0 && steps < MAX_EBR_CHAIN) {
    if (visited.has(currentEbrLba)) {
      warnings.push(`Ciclo infinito detectado en cadena EBR en LBA ${currentEbrLba}; recorrido detenido de forma segura.`);
      break;
    }
    visited.add(currentEbrLba);
    steps++;

    if (currentEbrLba >= device.totalSectors) {
      warnings.push(`Puntero EBR fuera de límites (LBA ${currentEbrLba}).`);
      break;
    }

    const ebr = device.readSectors(currentEbrLba, 1, 'READ_EBR', 1);
    if (ebr.length < 512 || ebr.readUInt16LE(510) !== 0xaa55) {
      warnings.push(`EBR corrupto o sin firma 0x55AA en LBA ${currentEbrLba}.`);
      break;
    }

    const partType = ebr[446 + 4];
    const relStart = ebr.readUInt32LE(446 + 8);
    const secCount = ebr.readUInt32LE(446 + 12);

    if (partType !== 0 && secCount > 0) {
      const absStart = currentEbrLba + relStart;
      const probe = probeFilesystemSignature(device, absStart);
      partitions.push({
        partitionIndex: startingIndex + partitions.length,
        scheme: 'MBR',
        startLba: absStart,
        sectorCount: secCount,
        sizeBytes: secCount * device.sectorSize,
        typeCode: `0x${partType.toString(16).toUpperCase().padStart(2, '0')}`,
        typeDescription: `${MBR_TYPE_NAMES[partType] ?? 'Lógica'} (EBR)`,
        filesystemType: probe.filesystemType,
        volumeLabel: probe.volumeLabel,
        isBootable: false,
        isEncrypted: probe.isEncrypted,
        parseWarnings: probe.warnings,
        volumeGeometry: probe.volumeGeometry,
      });
    }

    const nextType = ebr[462 + 4];
    const nextRel = ebr.readUInt32LE(462 + 8);
    if ((nextType === 0x05 || nextType === 0x0f) && nextRel > 0) {
      currentEbrLba = extendedBaseLba + nextRel;
    } else {
      break;
    }
  }

  return {partitions, warnings};
}

function parseGpt(
  device: ReadOnlyBlockDevice,
  header: Buffer,
): {partitions: PartitionInfo[]; warnings: string[]} {
  const partitions: PartitionInfo[] = [];
  const warnings: string[] = [];

  if (header.length < 92 || header.subarray(0, 8).toString('ascii') !== 'EFI PART') {
    warnings.push('Cabecera GPT inválida en LBA 1.');
    return {partitions, warnings};
  }

  const headerSize = header.readUInt32LE(12);
  if (headerSize < 92 || headerSize > 512) {
    warnings.push(`Tamaño de cabecera GPT anómalo (${headerSize} bytes).`);
    return {partitions, warnings};
  }

  const expectedHeaderCrc = header.readUInt32LE(16);
  const headerCopy = Buffer.from(header.subarray(0, headerSize));
  headerCopy.writeUInt32LE(0, 16);
  const actualHeaderCrc = crc32(headerCopy);
  if (actualHeaderCrc !== expectedHeaderCrc) {
    warnings.push(
      `CRC32 de cabecera GPT no coincide (esperado 0x${expectedHeaderCrc.toString(16)}, calculado 0x${actualHeaderCrc.toString(16)}).`,
    );
  }

  const partEntryLba = Number(header.readBigUInt64LE(72));
  const numPartEntries = Math.min(header.readUInt32LE(80), MAX_GPT_ENTRIES);
  const sizeOfPartEntry = header.readUInt32LE(84);

  if (sizeOfPartEntry < 128 || sizeOfPartEntry > 512 || partEntryLba >= device.totalSectors) {
    warnings.push('Tabla de entradas GPT fuera de límites o tamaño de entrada inválido.');
    return {partitions, warnings};
  }

  const totalTableBytes = numPartEntries * sizeOfPartEntry;
  const sectorsToRead = Math.ceil(totalTableBytes / device.sectorSize);
  const entryTable = device.readSectors(partEntryLba, sectorsToRead, 'READ_GPT_ENTRIES', 1);

  const expectedEntriesCrc = header.readUInt32LE(88);
  if (entryTable.length >= totalTableBytes) {
    const actualEntriesCrc = crc32(entryTable.subarray(0, totalTableBytes));
    if (actualEntriesCrc !== expectedEntriesCrc) {
      warnings.push('CRC32 de tabla de entradas GPT no coincide; los registros pueden estar parcialmente dañados.');
    }
  }

  let idx = 0;
  for (let i = 0; i < numPartEntries; i++) {
    const off = i * sizeOfPartEntry;
    if (off + 128 > entryTable.length) break;

    const typeGuidBuf = entryTable.subarray(off, off + 16);
    if (typeGuidBuf.every((b) => b === 0)) continue;

    const typeGuid = formatGuid(typeGuidBuf);
    const firstLba = Number(entryTable.readBigUInt64LE(off + 32));
    const lastLba = Number(entryTable.readBigUInt64LE(off + 40));
    const partName = decodeUtf16LeTrimmed(entryTable.subarray(off + 56, off + 128));

    if (lastLba < firstLba || firstLba >= device.totalSectors) {
      warnings.push(`Entrada GPT #${i} con rango LBA inválido (${firstLba}..${lastLba}), omitida.`);
      continue;
    }

    const sectorCount = Math.min(lastLba - firstLba + 1, device.totalSectors - firstLba);
    const probe = probeFilesystemSignature(device, firstLba);
    const partWarnings = [...probe.warnings];
    if (lastLba >= device.totalSectors) {
      partWarnings.push(`lastLba (${lastLba}) supera el total de sectores de la imagen (${device.totalSectors - 1}).`);
    }

    partitions.push({
      partitionIndex: idx++,
      scheme: 'GPT',
      startLba: firstLba,
      sectorCount,
      sizeBytes: sectorCount * device.sectorSize,
      typeCode: typeGuid,
      typeDescription: GPT_GUID_NAMES[typeGuid] ?? 'Partición GPT',
      filesystemType: probe.filesystemType,
      volumeLabel: partName || probe.volumeLabel,
      isBootable: false,
      isEncrypted: probe.isEncrypted,
      parseWarnings: partWarnings,
      volumeGeometry: probe.volumeGeometry,
    });
  }

  return {partitions, warnings};
}
