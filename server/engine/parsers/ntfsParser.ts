import type {
  DataRunExtent,
  PartitionInfo,
  RecoveredFileEntry,
  RecoveryConfidence,
} from '../../../shared/contract.ts';
import type {ReadOnlyBlockDevice} from '../readOnlyDevice.ts';

const MAX_MFT_RECORDS_SCAN = 4096;
const MAX_ATTR_ITERATIONS = 64;
const MAX_DATA_RUNS = 2048;
const FILETIME_EPOCH_DIFF_MS = 11644473600000n;

function filetimeToIso(ftLow: number, ftHigh: number): string | null {
  try {
    const ticks = (BigInt(ftHigh) << 32n) | BigInt(ftLow);
    if (ticks === 0n) return null;
    const msSinceUnix = ticks / 10000n - FILETIME_EPOCH_DIFF_MS;
    if (msSinceUnix < -8640000000000000n || msSinceUnix > 8640000000000000n) return null;
    return new Date(Number(msSinceUnix)).toISOString();
  } catch {
    return null;
  }
}

function applyUsaFixup(record: Buffer, bytesPerSector: number): {ok: boolean; warning?: string} {
  if (record.length < 48) return {ok: false, warning: 'Registro MFT truncado (<48 bytes).'};
  const usaOffset = record.readUInt16LE(4);
  const usaCount = record.readUInt16LE(6);

  if (usaCount < 2 || usaOffset < 42 || usaOffset + usaCount * 2 > record.length) {
    return {ok: false, warning: 'Update Sequence Array (USA) fuera de límites en registro MFT.'};
  }

  const usn = record.readUInt16LE(usaOffset);
  const sectorCount = usaCount - 1;
  for (let s = 0; s < sectorCount; s++) {
    const sectorEndOffset = (s + 1) * bytesPerSector - 2;
    if (sectorEndOffset + 2 > record.length) break;
    const actualEndWord = record.readUInt16LE(sectorEndOffset);
    if (actualEndWord !== usn) {
      return {
        ok: false,
        warning: `Fallo de integridad USA en sector ${s} del registro MFT (esperado 0x${usn.toString(16)}, leído 0x${actualEndWord.toString(16)}).`,
      };
    }
    const replacementWord = record.readUInt16LE(usaOffset + 2 + s * 2);
    record.writeUInt16LE(replacementWord, sectorEndOffset);
  }

  return {ok: true};
}

function decodeDataRuns(
  runBytes: Buffer,
  partitionByteStart: number,
  bytesPerCluster: number,
  volumeSizeBytes: number,
): {runs: DataRunExtent[]; warnings: string[]} {
  const runs: DataRunExtent[] = [];
  const warnings: string[] = [];
  let pos = 0;
  let prevLcn = 0;
  let iterations = 0;

  while (pos < runBytes.length && iterations < MAX_DATA_RUNS) {
    iterations++;
    const header = runBytes[pos++];
    if (header === 0) break;

    const lenSize = header & 0x0f;
    const offSize = (header >> 4) & 0x0f;
    if (lenSize === 0 || lenSize > 8 || offSize > 8 || pos + lenSize + offSize > runBytes.length) {
      warnings.push('Data run NTFS malformado o truncado.');
      break;
    }

    let clusterCount = 0;
    for (let i = 0; i < lenSize; i++) {
      clusterCount += runBytes[pos++] * Math.pow(256, i);
    }

    let lcnDelta = 0;
    if (offSize > 0) {
      for (let i = 0; i < offSize; i++) {
        lcnDelta += runBytes[pos++] * Math.pow(256, i);
      }
      const signBit = Math.pow(256, offSize - 1) * 0x80;
      if (lcnDelta >= signBit) {
        lcnDelta -= Math.pow(256, offSize);
      }
    }

    if (offSize === 0) {
      // Sparse run: hueco lógico relleno de ceros; se conserva para no
      // desplazar los runs posteriores.
      if (clusterCount > 0) {
        runs.push({
          lcn: 0,
          clusterCount,
          byteOffset: 0,
          byteLength: clusterCount * bytesPerCluster,
          isSparse: true,
        });
      }
      continue;
    }

    const currentLcn = prevLcn + lcnDelta;
    prevLcn = currentLcn;

    if (currentLcn < 0 || clusterCount <= 0) {
      warnings.push(`Data run NTFS con LCN negativo o longitud cero (LCN=${currentLcn}).`);
      break;
    }

    const relByteOffset = currentLcn * bytesPerCluster;
    const byteLength = clusterCount * bytesPerCluster;
    if (relByteOffset + byteLength > volumeSizeBytes) {
      warnings.push(`Data run NTFS excede los límites del volumen (LCN=${currentLcn}).`);
      break;
    }

    runs.push({
      lcn: currentLcn,
      clusterCount,
      byteOffset: partitionByteStart + relByteOffset,
      byteLength,
    });
  }

  return {runs, warnings};
}

export function parseNtfsPartition(
  device: ReadOnlyBlockDevice,
  partition: PartitionInfo,
  trimLikely: boolean,
): {files: RecoveredFileEntry[]; warnings: string[]} {
  const warnings: string[] = [];
  const files: RecoveredFileEntry[] = [];

  const partOffsetBytes = partition.startLba * device.sectorSize;
  const partSizeBytes = partition.sizeBytes;
  const bootSector = device.readSectors(partition.startLba, 1, 'NTFS_READ_BOOT', 1);

  if (bootSector.length < 512) {
    warnings.push('No se pudo leer el $Boot de la partición NTFS.');
    return {files, warnings};
  }

  const oem = bootSector.subarray(3, 11).toString('ascii');
  if (oem === '-FVE-FS-') {
    warnings.push('Volumen protegido por BitLocker (-FVE-FS-). Los registros $MFT están cifrados.');
    return {files, warnings};
  }
  if (oem !== 'NTFS    ') {
    warnings.push(`Firma OEM inválida para NTFS: "${oem}".`);
    return {files, warnings};
  }

  const bytesPerSector = bootSector.readUInt16LE(11);
  const sectorsPerCluster = bootSector[13];
  const totalSectors = Number(bootSector.readBigUInt64LE(40));
  const mftLcn = Number(bootSector.readBigUInt64LE(48));
  const rawClustersPerMftRecord = bootSector.readInt8(64);

  if (
    ![512, 1024, 2048, 4096].includes(bytesPerSector) ||
    sectorsPerCluster === 0 ||
    (sectorsPerCluster & (sectorsPerCluster - 1)) !== 0
  ) {
    warnings.push(`Geometría NTFS inválida (bytesPerSector=${bytesPerSector}, sectorsPerCluster=${sectorsPerCluster}).`);
    return {files, warnings};
  }

  const bytesPerCluster = bytesPerSector * sectorsPerCluster;
  const mftRecordSize =
    rawClustersPerMftRecord > 0
      ? rawClustersPerMftRecord * bytesPerCluster
      : 1 << Math.abs(rawClustersPerMftRecord);

  if (mftRecordSize < 512 || mftRecordSize > 4096) {
    warnings.push(`Tamaño de registro MFT fuera de rango (${mftRecordSize} bytes).`);
    return {files, warnings};
  }

  const mftByteOffset = partOffsetBytes + mftLcn * bytesPerCluster;
  if (mftByteOffset >= device.sizeBytes || mftLcn * bytesPerCluster >= partSizeBytes) {
    warnings.push('Puntero $MFT fuera de límites de la partición.');
    return {files, warnings};
  }

  // Read MFT Record #0 first to determine $MFT's own data runs
  const mft0Buf = Buffer.from(device.readAt(mftByteOffset, mftRecordSize, 'NTFS_READ_MFT0', 1));
  let mftRuns: DataRunExtent[] = [
    {
      lcn: mftLcn,
      clusterCount: Math.max(1, Math.ceil((256 * mftRecordSize) / bytesPerCluster)),
      byteOffset: mftByteOffset,
      byteLength: 256 * mftRecordSize,
    },
  ];

  if (mft0Buf.length === mftRecordSize && mft0Buf.subarray(0, 4).toString('ascii') === 'FILE') {
    const fix0 = applyUsaFixup(mft0Buf, bytesPerSector);
    if (fix0.ok) {
      let off = mft0Buf.readUInt16LE(20);
      let it = 0;
      while (off + 8 <= mft0Buf.length && it < MAX_ATTR_ITERATIONS) {
        it++;
        const attrType = mft0Buf.readUInt32LE(off);
        if (attrType === 0xffffffff) break;
        const attrLen = mft0Buf.readUInt32LE(off + 4);
        if (attrLen < 16 || off + attrLen > mft0Buf.length) break;
        if (attrType === 0x80 && mft0Buf[off + 8] === 1) {
          const runOff = mft0Buf.readUInt16LE(off + 32);
          if (off + runOff < off + attrLen) {
            const decoded = decodeDataRuns(
              mft0Buf.subarray(off + runOff, off + attrLen),
              partOffsetBytes,
              bytesPerCluster,
              Math.max(partSizeBytes, totalSectors * bytesPerSector),
            );
            if (decoded.runs.length > 0) {
              mftRuns = decoded.runs;
            }
          }
        }
        off += attrLen;
      }
    }
  }

  // Scan MFT records across the MFT runs
  interface RawMftMeta {
    recordNumber: number;
    parentRecordNumber: number;
    name: string;
    isDirectory: boolean;
    isDeleted: boolean;
    sizeBytes: number;
    createdUtc: string | null;
    modifiedUtc: string | null;
    isResident: boolean;
    dataRuns: DataRunExtent[];
    residentBase64?: string;
    warnings: string[];
  }

  const parsedMap = new Map<number, RawMftMeta>();
  let currentRecordNumber = 0;

  for (const run of mftRuns) {
    if (currentRecordNumber >= MAX_MFT_RECORDS_SCAN) break;
    const maxBytesInRun = Math.min(run.byteLength, (MAX_MFT_RECORDS_SCAN - currentRecordNumber) * mftRecordSize);
    const chunk = device.readAt(run.byteOffset, maxBytesInRun, 'NTFS_SCAN_MFT', 1);
    const count = Math.floor(chunk.length / mftRecordSize);

    for (let i = 0; i < count; i++) {
      const recNo = currentRecordNumber++;
      const rec = Buffer.from(chunk.subarray(i * mftRecordSize, (i + 1) * mftRecordSize));
      if (rec.subarray(0, 4).toString('ascii') !== 'FILE') continue;

      const recWarnings: string[] = [];
      const fix = applyUsaFixup(rec, bytesPerSector);
      if (!fix.ok && fix.warning) {
        recWarnings.push(fix.warning);
      }

      const flags = rec.readUInt16LE(22);
      const isInUse = (flags & 0x01) !== 0;
      const isDirectory = (flags & 0x02) !== 0;

      let attrOffset = rec.readUInt16LE(20);
      if (attrOffset < 42 || attrOffset >= mftRecordSize) continue;

      let bestName = '';
      let bestNamespace = -1;
      let parentRef = 5;
      let createdUtc: string | null = null;
      let modifiedUtc: string | null = null;
      let dataSize = 0;
      let isResident = true;
      let dataRuns: DataRunExtent[] = [];
      let residentBase64: string | undefined;
      let hasDataAttr = false;

      let iter = 0;
      while (attrOffset + 8 <= mftRecordSize && iter < MAX_ATTR_ITERATIONS) {
        iter++;
        const attrType = rec.readUInt32LE(attrOffset);
        if (attrType === 0xffffffff) break;
        const attrLen = rec.readUInt32LE(attrOffset + 4);
        if (attrLen < 16 || attrOffset + attrLen > mftRecordSize) {
          recWarnings.push('Atributo MFT truncado o longitud inválida.');
          break;
        }

        const nonResident = rec[attrOffset + 8];
        const nameLen = rec[attrOffset + 9];

        if (attrType === 0x10 && nonResident === 0) {
          // $STANDARD_INFORMATION
          const contentOff = attrOffset + rec.readUInt16LE(attrOffset + 20);
          if (contentOff + 32 <= attrOffset + attrLen) {
            createdUtc = filetimeToIso(rec.readUInt32LE(contentOff), rec.readUInt32LE(contentOff + 4));
            modifiedUtc = filetimeToIso(rec.readUInt32LE(contentOff + 8), rec.readUInt32LE(contentOff + 12));
          }
        } else if (attrType === 0x30 && nonResident === 0) {
          // $FILE_NAME
          const contentOff = attrOffset + rec.readUInt16LE(attrOffset + 20);
          if (contentOff + 66 <= attrOffset + attrLen) {
            const pLow = rec.readUInt32LE(contentOff);
            const pHigh = rec.readUInt16LE(contentOff + 4);
            const candidateParent = pLow + pHigh * 0x100000000;
            const fnameLenChars = rec[contentOff + 64];
            const fnameNamespace = rec[contentOff + 65];
            const fnameByteLen = fnameLenChars * 2;

            if (contentOff + 66 + fnameByteLen <= attrOffset + attrLen) {
              const candidateName = rec
                .subarray(contentOff + 66, contentOff + 66 + fnameByteLen)
                .toString('utf16le');

              // Prefer Win32 (1) or Win32+DOS (3) over DOS-only (2)
              const rank = fnameNamespace === 1 || fnameNamespace === 3 ? 3 : fnameNamespace === 0 ? 2 : 1;
              if (rank > bestNamespace) {
                bestNamespace = rank;
                bestName = candidateName;
                parentRef = candidateParent;
              }
              if (!createdUtc) {
                createdUtc = filetimeToIso(
                  rec.readUInt32LE(contentOff + 8),
                  rec.readUInt32LE(contentOff + 12),
                );
              }
              if (!modifiedUtc) {
                modifiedUtc = filetimeToIso(
                  rec.readUInt32LE(contentOff + 16),
                  rec.readUInt32LE(contentOff + 20),
                );
              }
              if (!hasDataAttr && !isDirectory) {
                dataSize = Number(rec.readBigUInt64LE(contentOff + 48));
              }
            }
          }
        } else if (attrType === 0x80 && nameLen === 0) {
          // Unnamed primary $DATA stream
          hasDataAttr = true;
          if (nonResident === 0) {
            isResident = true;
            const contentLen = rec.readUInt32LE(attrOffset + 16);
            const contentOff = attrOffset + rec.readUInt16LE(attrOffset + 20);
            if (contentOff + contentLen <= attrOffset + attrLen) {
              dataSize = contentLen;
              residentBase64 = rec.subarray(contentOff, contentOff + contentLen).toString('base64');
            }
          } else {
            isResident = false;
            if (attrOffset + 56 <= attrOffset + attrLen) {
              dataSize = Number(rec.readBigUInt64LE(attrOffset + 48));
              const runOff = rec.readUInt16LE(attrOffset + 32);
              if (attrOffset + runOff < attrOffset + attrLen) {
                const decoded = decodeDataRuns(
                  rec.subarray(attrOffset + runOff, attrOffset + attrLen),
                  partOffsetBytes,
                  bytesPerCluster,
                  Math.max(partSizeBytes, totalSectors * bytesPerSector),
                );
                dataRuns = decoded.runs;
                recWarnings.push(...decoded.warnings);
              }
            }
          }
        }

        attrOffset += attrLen;
      }

      if (!bestName) continue;
      // Skip internal NTFS system metafiles ($MFT, $Boot, etc. 0..11) unless deleted user files
      if (recNo < 12 && bestName.startsWith('$') && isInUse) {
        parsedMap.set(recNo, {
          recordNumber: recNo,
          parentRecordNumber: parentRef,
          name: bestName,
          isDirectory: true,
          isDeleted: false,
          sizeBytes: 0,
          createdUtc,
          modifiedUtc,
          isResident: true,
          dataRuns: [],
          warnings: recWarnings,
        });
        continue;
      }

      parsedMap.set(recNo, {
        recordNumber: recNo,
        parentRecordNumber: parentRef,
        name: bestName,
        isDirectory,
        isDeleted: !isInUse,
        sizeBytes: isDirectory ? 0 : dataSize,
        createdUtc,
        modifiedUtc,
        isResident,
        dataRuns,
        residentBase64,
        warnings: recWarnings,
      });
    }
  }

  const resolvePath = (recNo: number): string => {
    const parts: string[] = [];
    const visited = new Set<number>();
    let curr: number | undefined = recNo;
    let depth = 0;

    while (curr !== undefined && depth < 32) {
      if (visited.has(curr)) break;
      visited.add(curr);
      const node = parsedMap.get(curr);
      if (!node) break;
      if (curr === 5 || node.name === '.') break;
      parts.unshift(node.name);
      if (node.parentRecordNumber === curr) break;
      curr = node.parentRecordNumber;
      depth++;
    }
    return '/' + parts.join('/');
  };

  for (const [recNo, meta] of parsedMap.entries()) {
    // Exclude hidden NTFS metadata records 0..11 from user file explorer
    if (recNo < 12) continue;

    let confidence: RecoveryConfidence = 'ALTA';
    let reason = 'Archivo activo con metadatos y asignación íntegros.';

    if (meta.isDirectory) {
      confidence = meta.isDeleted ? 'MEDIA' : 'ALTA';
      reason = meta.isDeleted ? 'Entrada de directorio borrada en $MFT.' : 'Directorio activo.';
    } else if (meta.isDeleted) {
      if (meta.isResident && meta.residentBase64 !== undefined) {
        confidence = 'ALTA';
        reason = 'Archivo residente almacenado íntegramente dentro del registro $MFT (inmune a fragmentación externa).';
      } else if (meta.dataRuns.length > 0) {
        if (trimLikely) {
          confidence = 'BAJA';
          reason = 'Archivo borrado no residente en SSD/NVMe: TRIM puede haber borrado los bloques físicos.';
        } else {
          confidence = 'MEDIA';
          reason = 'Registro $MFT borrado con data runs válidos; recuperable si los clústeres no fueron sobrescritos.';
        }
      } else {
        confidence = 'NULA';
        reason = 'Sin data runs ni contenido residente en el registro $MFT.';
      }
    }

    files.push({
      partitionIndex: partition.partitionIndex,
      filesystemType: 'NTFS',
      recordId: `MFT#${recNo}`,
      parentRecordId: `MFT#${meta.parentRecordNumber}`,
      name: meta.name,
      fullPath: resolvePath(recNo),
      isDirectory: meta.isDirectory,
      isDeleted: meta.isDeleted,
      sizeBytes: meta.sizeBytes,
      createdUtc: meta.createdUtc,
      modifiedUtc: meta.modifiedUtc,
      recoveryConfidence: confidence,
      confidenceReason: reason,
      isResident: meta.isResident,
      dataRuns: meta.dataRuns,
      residentBase64: meta.residentBase64,
      warnings: meta.warnings,
    });
  }

  return {files, warnings};
}

export function extractNtfsFileContent(
  device: ReadOnlyBlockDevice,
  entry: RecoveredFileEntry,
): Buffer {
  if (entry.isResident && entry.residentBase64 !== undefined) {
    return Buffer.from(entry.residentBase64, 'base64').subarray(0, entry.sizeBytes);
  }
  if (entry.dataRuns.length === 0 || entry.sizeBytes === 0) {
    return Buffer.alloc(0);
  }

  const chunks: Buffer[] = [];
  let remaining = entry.sizeBytes;
  for (const run of entry.dataRuns) {
    if (remaining <= 0) break;
    if (run.isSparse === true) {
      const hole = Math.min(remaining, run.byteLength);
      chunks.push(Buffer.alloc(hole));
      remaining -= hole;
      continue;
    }
    const toRead = Math.min(remaining, run.byteLength);
    const data = device.readAt(run.byteOffset, toRead, 'EXTRACT_NTFS_RUN', 1);
    chunks.push(data);
    remaining -= data.length;
  }
  return Buffer.concat(chunks).subarray(0, entry.sizeBytes);
}
