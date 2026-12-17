import type {
  DataRunExtent,
  DeepScanResult,
  LostPartitionCandidate,
  PartitionInfo,
  RecoveredFileEntry,
  RecoveryConfidence,
} from '../../../shared/contract.ts';
import type {ReadOnlyBlockDevice} from '../readOnlyDevice.ts';
import {probeFilesystemSignature} from './partitionParser.ts';

function applyUsaFixupSafe(record: Buffer, bytesPerSector: number): boolean {
  if (record.length < 48) return false;
  const usaOffset = record.readUInt16LE(4);
  const usaCount = record.readUInt16LE(6);
  if (usaCount < 2 || usaOffset < 42 || usaOffset + usaCount * 2 > record.length) return false;
  const usn = record.readUInt16LE(usaOffset);
  const sectorCount = usaCount - 1;
  for (let s = 0; s < sectorCount; s++) {
    const endOff = (s + 1) * bytesPerSector - 2;
    if (endOff + 2 > record.length) break;
    if (record.readUInt16LE(endOff) !== usn) return false;
    record.writeUInt16LE(record.readUInt16LE(usaOffset + 2 + s * 2), endOff);
  }
  return true;
}

function decodeDataRunsBounded(
  runBytes: Buffer,
  baseByteOffset: number,
  bytesPerCluster: number,
  maxDeviceBytes: number,
): DataRunExtent[] {
  const runs: DataRunExtent[] = [];
  let pos = 0;
  let prevLcn = 0;
  let guard = 0;
  while (pos < runBytes.length && guard < 256) {
    guard++;
    const header = runBytes[pos++];
    if (header === 0) break;
    const lenSize = header & 0x0f;
    const offSize = (header >> 4) & 0x0f;
    if (lenSize === 0 || lenSize > 8 || offSize > 8 || pos + lenSize + offSize > runBytes.length) break;
    let count = 0;
    for (let i = 0; i < lenSize; i++) count += runBytes[pos++] * Math.pow(256, i);
    let delta = 0;
    for (let i = 0; i < offSize; i++) delta += runBytes[pos++] * Math.pow(256, i);
    if (offSize > 0 && delta >= Math.pow(256, offSize - 1) * 0x80) {
      delta -= Math.pow(256, offSize);
    }
    if (offSize === 0) {
      if (count > 0) {
        runs.push({
          lcn: 0,
          clusterCount: count,
          byteOffset: 0,
          byteLength: count * bytesPerCluster,
          isSparse: true,
        });
      }
      continue;
    }
    const lcn = prevLcn + delta;
    prevLcn = lcn;
    if (lcn < 0 || count <= 0) break;
    const byteOffset = baseByteOffset + lcn * bytesPerCluster;
    const byteLength = count * bytesPerCluster;
    if (byteOffset + byteLength > maxDeviceBytes) break;
    runs.push({lcn, clusterCount: count, byteOffset, byteLength});
  }
  return runs;
}

/**
 * DMDE / TestDisk-style deep lost partition detector.
 * Scans sector headers for orphaned NTFS, FAT32, exFAT, and BitLocker VBRs
 * (including backup NTFS boot sectors at volume end) even if MBR/GPT is wiped.
 */
export function scanLostPartitions(
  device: ReadOnlyBlockDevice,
  existingPartitions: PartitionInfo[],
): {
  candidates: LostPartitionCandidate[];
  recoveredPartitions: PartitionInfo[];
} {
  const candidates: LostPartitionCandidate[] = [];
  const recoveredPartitions: PartitionInfo[] = [];
  const mappedStartLbas = new Set(existingPartitions.map((p) => p.startLba));
  const seenStartLbas = new Set<number>();

  const maxScanBytes = Math.min(device.sizeBytes, 16 * 1024 * 1024);
  const buf = device.readAt(0, maxScanBytes, 'DEEP_SCAN_LOST_PARTITIONS', 4);
  const sectorSize = device.sectorSize;
  const totalScanSectors = Math.floor(buf.length / sectorSize);

  let nextPartitionIndex =
    existingPartitions.length > 0
      ? Math.max(...existingPartitions.map((p) => p.partitionIndex)) + 1
      : 0;

  for (let lba = 0; lba < totalScanSectors; lba++) {
    const off = lba * sectorSize;
    if (off + 512 > buf.length) break;

    const oem = buf.subarray(off + 3, off + 11).toString('ascii');
    const fat32 = buf.subarray(off + 82, off + 90).toString('ascii');
    const bootSig = buf.readUInt16LE(off + 510);

    const looksLikeNtfs = oem === 'NTFS    ';
    const looksLikeExfat = oem === 'EXFAT   ';
    const looksLikeBitlocker = oem === '-FVE-FS-';
    const looksLikeFat32 = fat32 === 'FAT32   ' && bootSig === 0xaa55;

    if (!looksLikeNtfs && !looksLikeExfat && !looksLikeBitlocker && !looksLikeFat32) {
      continue;
    }

    let candidateStartLba = lba;
    let estimatedSectors = 0;
    let isBackupBoot = false;

    if (looksLikeNtfs) {
      const bps = buf.readUInt16LE(off + 11);
      const spc = buf[off + 13];
      const totalVolSectors = Number(buf.readBigUInt64LE(off + 40));
      if (![512, 1024, 2048, 4096].includes(bps) || spc === 0 || (spc & (spc - 1)) !== 0) {
        continue;
      }
      estimatedSectors = Math.max(1, Math.min(totalVolSectors + 1, device.totalSectors - lba));

      // Check if this is the backup NTFS $Boot sector placed at the end of a volume
      const potentialStart = lba - totalVolSectors;
      if (potentialStart >= 0 && totalVolSectors > 16 && potentialStart < lba) {
        const primaryProbe = probeFilesystemSignature(device, potentialStart);
        if (primaryProbe.filesystemType === 'NTFS') {
          isBackupBoot = true;
          candidateStartLba = potentialStart;
        }
      }
    } else if (looksLikeFat32) {
      const totalFatSec = buf.readUInt32LE(off + 32) || buf.readUInt16LE(off + 19);
      estimatedSectors = Math.max(1, Math.min(totalFatSec || device.totalSectors - lba, device.totalSectors - lba));
    } else if (looksLikeExfat) {
      const volLen = Number(buf.readBigUInt64LE(off + 72));
      estimatedSectors = Math.max(1, Math.min(volLen || device.totalSectors - lba, device.totalSectors - lba));
    } else {
      estimatedSectors = Math.max(1, device.totalSectors - lba);
    }

    if (seenStartLbas.has(candidateStartLba)) continue;
    seenStartLbas.add(candidateStartLba);

    const alreadyMapped = mappedStartLbas.has(candidateStartLba);
    const probe = probeFilesystemSignature(device, candidateStartLba);
    if (probe.filesystemType === 'RAW') continue;

    const confidence: RecoveryConfidence = isBackupBoot ? 'MEDIA' : 'ALTA';
    candidates.push({
      startLba: candidateStartLba,
      estimatedSectors,
      sizeBytes: estimatedSectors * sectorSize,
      filesystemType: probe.filesystemType,
      volumeLabel: probe.volumeLabel || `Partición ${probe.filesystemType}`,
      isBackupBootSector: isBackupBoot,
      alreadyMapped,
      confidence,
      detail: alreadyMapped
        ? `Ya registrada en la tabla MBR/GPT (LBA ${candidateStartLba}).`
        : isBackupBoot
          ? `Detectada por espejo $Boot NTFS en LBA ${lba} -> inicio reconstruido en LBA ${candidateStartLba}.`
          : `Cabecera ${probe.filesystemType} huérfana localizada en LBA ${candidateStartLba} fuera de MBR/GPT.`,
    });

    if (!alreadyMapped) {
      recoveredPartitions.push({
        partitionIndex: nextPartitionIndex++,
        scheme: 'SUPERFLOPPY',
        startLba: candidateStartLba,
        sectorCount: estimatedSectors,
        sizeBytes: estimatedSectors * sectorSize,
        typeCode: 'LOST_VBR_SCAN',
        typeDescription: `Partición perdida reconstruida (${probe.filesystemType})`,
        filesystemType: probe.filesystemType,
        volumeLabel: probe.volumeLabel || `Rescatada_${probe.filesystemType}`,
        isBootable: false,
        isEncrypted: probe.isEncrypted,
        parseWarnings: [
          `Localizada mediante búsqueda profunda de cabeceras VBR en LBA ${candidateStartLba}.`,
          ...probe.warnings,
        ],
        volumeGeometry: probe.volumeGeometry,
      });
    }
  }

  return {candidates, recoveredPartitions};
}

/**
 * Raw MFT Orphan Scanner (GetDataBack / R-Studio style):
 * Walks raw sectors in 512B increments looking for valid 'FILE' MFT records
 * outside the active parsed catalog (e.g. after quick format or damaged $MFT).
 */
export function scanRawMftOrphans(
  device: ReadOnlyBlockDevice,
  partitions: PartitionInfo[],
  existingFiles: RecoveredFileEntry[],
): {orphanFiles: RecoveredFileEntry[]; warnings: string[]} {
  const orphanFiles: RecoveredFileEntry[] = [];
  const warnings: string[] = [];

  const knownKeys = new Set(
    existingFiles.map((f) => `${f.partitionIndex}:${f.recordId}`),
  );
  const existingNames = new Set(existingFiles.map((f) => `${f.name}:${f.sizeBytes}`));

  const ntfsParts = partitions.filter((p) => p.filesystemType === 'NTFS');
  const maxBytes = Math.min(device.sizeBytes, 16 * 1024 * 1024);
  const buf = device.readAt(0, maxBytes, 'DEEP_SCAN_RAW_MFT', 4);
  const mftRecordSize = 1024;
  const seenOffsets = new Set<number>();

  for (let off = 0; off + mftRecordSize <= buf.length; off += 512) {
    if (buf.subarray(off, off + 4).toString('ascii') !== 'FILE') continue;
    if (seenOffsets.has(off)) continue;

    const rec = Buffer.from(buf.subarray(off, off + mftRecordSize));
    if (!applyUsaFixupSafe(rec, device.sectorSize)) continue;

    const recNo = rec.readUInt32LE(44);
    if (recNo < 12) continue;

    const currentLba = Math.floor(off / device.sectorSize);
    // Associate record with matching partition if inside one
    const hostPart =
      ntfsParts.find((p) => currentLba >= p.startLba && currentLba < p.startLba + p.sectorCount) ??
      ntfsParts[0];
    const partIndex = hostPart?.partitionIndex ?? 0;

    if (knownKeys.has(`${partIndex}:MFT#${recNo}`)) continue;

    const partBaseByte = (hostPart?.startLba ?? 0) * device.sectorSize;
    const bytesPerCluster = hostPart?.volumeGeometry?.bytesPerCluster ?? 4096;

    const flags = rec.readUInt16LE(22);
    const isInUse = (flags & 0x01) !== 0;
    const isDirectory = (flags & 0x02) !== 0;

    let attrOffset = rec.readUInt16LE(20);
    if (attrOffset < 42 || attrOffset >= mftRecordSize) continue;

    let name = '';
    let parentRef = 5;
    let sizeBytes = 0;
    let isResident = true;
    let dataRuns: DataRunExtent[] = [];
    let residentBase64: string | undefined;

    let guard = 0;
    while (attrOffset + 8 <= mftRecordSize && guard < 32) {
      guard++;
      const attrType = rec.readUInt32LE(attrOffset);
      if (attrType === 0xffffffff) break;
      const attrLen = rec.readUInt32LE(attrOffset + 4);
      if (attrLen < 16 || attrOffset + attrLen > mftRecordSize) break;
      const nonResident = rec[attrOffset + 8];
      const nameLen = rec[attrOffset + 9];

      if (attrType === 0x30 && nonResident === 0) {
        const contentOff = attrOffset + rec.readUInt16LE(attrOffset + 20);
        if (contentOff + 66 <= attrOffset + attrLen) {
          parentRef = rec.readUInt32LE(contentOff);
          const chars = rec[contentOff + 64];
          const byteLen = chars * 2;
          if (contentOff + 66 + byteLen <= attrOffset + attrLen) {
            name = rec.subarray(contentOff + 66, contentOff + 66 + byteLen).toString('utf16le');
          }
          if (!sizeBytes && !isDirectory) {
            sizeBytes = Number(rec.readBigUInt64LE(contentOff + 48));
          }
        }
      } else if (attrType === 0x80 && nameLen === 0) {
        if (nonResident === 0) {
          const contentLen = rec.readUInt32LE(attrOffset + 16);
          const contentOff = attrOffset + rec.readUInt16LE(attrOffset + 20);
          if (contentOff + contentLen <= attrOffset + attrLen) {
            isResident = true;
            sizeBytes = contentLen;
            residentBase64 = rec.subarray(contentOff, contentOff + contentLen).toString('base64');
          }
        } else if (attrOffset + 56 <= attrOffset + attrLen) {
          isResident = false;
          sizeBytes = Number(rec.readBigUInt64LE(attrOffset + 48));
          const runOff = rec.readUInt16LE(attrOffset + 32);
          if (attrOffset + runOff < attrOffset + attrLen) {
            dataRuns = decodeDataRunsBounded(
              rec.subarray(attrOffset + runOff, attrOffset + attrLen),
              partBaseByte,
              bytesPerCluster,
              device.sizeBytes,
            );
          }
        }
      }
      attrOffset += attrLen;
    }

    if (!name || name.startsWith('$')) continue;
    if (existingNames.has(`${name}:${sizeBytes}`)) continue;

    seenOffsets.add(off);
    knownKeys.add(`${partIndex}:MFT#${recNo}`);
    existingNames.add(`${name}:${sizeBytes}`);

    orphanFiles.push({
      partitionIndex: partIndex,
      filesystemType: 'NTFS',
      recordId: `ORPHAN_MFT#${recNo}_LBA${currentLba}`,
      parentRecordId: `MFT#${parentRef}`,
      name,
      fullPath: `/__MFT_Huerfanos/${name}`,
      isDirectory,
      isDeleted: !isInUse,
      sizeBytes: isDirectory ? 0 : sizeBytes,
      createdUtc: null,
      modifiedUtc: null,
      recoveryConfidence:
        isResident && residentBase64
          ? 'ALTA'
          : dataRuns.length > 0
            ? 'MEDIA'
            : 'NULA',
      confidenceReason: `Registro FILE huérfano rescatado mediante escaneo crudo de sectores (LBA ${currentLba}).`,
      isResident,
      dataRuns,
      residentBase64,
      warnings: [`Recuperado fuera de $MFT principal (escaneo crudo LBA ${currentLba}).`],
    });
  }

  return {orphanFiles, warnings};
}

export function performDeepPartitionAndMftScan(
  device: ReadOnlyBlockDevice,
  existingPartitions: PartitionInfo[],
  existingFiles: RecoveredFileEntry[],
): {
  deepScan: DeepScanResult;
  mergedPartitions: PartitionInfo[];
  newOrphanFiles: RecoveredFileEntry[];
} {
  const {candidates, recoveredPartitions} = scanLostPartitions(device, existingPartitions);
  const mergedPartitions = [...existingPartitions, ...recoveredPartitions];
  const {orphanFiles, warnings} = scanRawMftOrphans(device, mergedPartitions, existingFiles);

  device.recordAudit(
    4,
    'DEEP_PARTITION_MFT_SCAN',
    0,
    Math.min(device.sizeBytes, 16 * 1024 * 1024),
    'OK',
    `Escaneo profundo: ${recoveredPartitions.length} partición(es) perdida(s) detectada(s), ${orphanFiles.length} entrada(s) MFT huérfana(s).`,
  );

  return {
    deepScan: {
      lostPartitions: candidates,
      orphanMftCount: orphanFiles.length,
      importedPartitionsCount: recoveredPartitions.length,
      importedFilesCount: orphanFiles.length,
      warnings,
    },
    mergedPartitions,
    newOrphanFiles: orphanFiles,
  };
}
