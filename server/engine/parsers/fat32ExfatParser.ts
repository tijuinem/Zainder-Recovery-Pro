import type {
  DataRunExtent,
  PartitionInfo,
  RecoveredFileEntry,
  RecoveryConfidence,
} from '../../../shared/contract.ts';
import type {ReadOnlyBlockDevice} from '../readOnlyDevice.ts';

const MAX_CLUSTER_CHAIN = 100000;
const MAX_DIR_ENTRIES = 16384;

function decodeDosDateTime(dosDate: number, dosTime: number): string | null {
  if (dosDate === 0) return null;
  const year = 1980 + ((dosDate >> 9) & 0x7f);
  const month = (dosDate >> 5) & 0x0f;
  const day = dosDate & 0x1f;
  const hour = (dosTime >> 11) & 0x1f;
  const minute = (dosTime >> 5) & 0x3f;
  const second = (dosTime & 0x1f) * 2;
  if (month < 1 || month > 12 || day < 1 || day > 31) return null;
  try {
    return new Date(Date.UTC(year, month - 1, day, hour, minute, second)).toISOString();
  } catch {
    return null;
  }
}

function decodeShort83Name(raw: Buffer, isDeleted: boolean): string {
  const bytes = Buffer.from(raw);
  if (isDeleted && bytes[0] === 0xe5) {
    bytes[0] = '_'.charCodeAt(0);
  }
  const stem = bytes.subarray(0, 8).toString('ascii').replace(/\s+$/g, '');
  const ext = bytes.subarray(8, 11).toString('ascii').replace(/\s+$/g, '');
  return ext.length > 0 ? `${stem}.${ext}` : stem;
}

function decodeLfnSegment(entry: Buffer): string {
  const chars: number[] = [];
  const offsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
  for (const off of offsets) {
    const code = entry.readUInt16LE(off);
    if (code === 0x0000 || code === 0xffff) break;
    chars.push(code);
  }
  return String.fromCharCode(...chars);
}

export function parseFat32Partition(
  device: ReadOnlyBlockDevice,
  partition: PartitionInfo,
  trimLikely: boolean,
): {files: RecoveredFileEntry[]; warnings: string[]} {
  const warnings: string[] = [];
  const files: RecoveredFileEntry[] = [];

  const partOffsetBytes = partition.startLba * device.sectorSize;
  const vbr = device.readSectors(partition.startLba, 1, 'FAT32_READ_BPB', 1);
  if (vbr.length < 512) {
    warnings.push('No se pudo leer el BPB de la partición FAT32.');
    return {files, warnings};
  }

  const bytesPerSector = vbr.readUInt16LE(11);
  const sectorsPerCluster = vbr[13];
  const reservedSectors = vbr.readUInt16LE(14);
  const numFats = vbr[16];
  const sectorsPerFat32 = vbr.readUInt32LE(36);
  const rootCluster = vbr.readUInt32LE(44);

  if (
    ![512, 1024, 2048, 4096].includes(bytesPerSector) ||
    sectorsPerCluster === 0 ||
    sectorsPerFat32 === 0 ||
    rootCluster < 2
  ) {
    warnings.push('BPB FAT32 con geometría inválida o corrupta.');
    return {files, warnings};
  }

  const bytesPerCluster = bytesPerSector * sectorsPerCluster;
  const fatOffsetBytes = partOffsetBytes + reservedSectors * bytesPerSector;
  const fatSizeBytes = sectorsPerFat32 * bytesPerSector;
  const dataAreaOffsetBytes =
    partOffsetBytes + (reservedSectors + numFats * sectorsPerFat32) * bytesPerSector;

  // Read primary FAT table (capped safely for parser resilience)
  const fatBuf = device.readAt(
    fatOffsetBytes,
    Math.min(fatSizeBytes, 8 * 1024 * 1024),
    'FAT32_READ_FAT',
    1,
  );
  const totalFatEntries = Math.floor(fatBuf.length / 4);

  const clusterToByteOffset = (cluster: number): number =>
    dataAreaOffsetBytes + (cluster - 2) * bytesPerCluster;

  const collectClusterChain = (
    startCluster: number,
    expectedSize: number,
    isDeleted: boolean,
  ): {runs: DataRunExtent[]; chainWarnings: string[]} => {
    const runs: DataRunExtent[] = [];
    const chainWarnings: string[] = [];
    if (startCluster < 2 || startCluster >= totalFatEntries) {
      return {runs, chainWarnings};
    }

    if (isDeleted) {
      // In FAT32, deleting zeroes out the FAT entries; estimate contiguous clusters from file size
      const neededClusters = Math.max(1, Math.ceil(expectedSize / bytesPerCluster));
      const byteOff = clusterToByteOffset(startCluster);
      const byteLen = neededClusters * bytesPerCluster;
      if (byteOff + byteLen <= partOffsetBytes + partition.sizeBytes) {
        runs.push({
          lcn: startCluster,
          clusterCount: neededClusters,
          byteOffset: byteOff,
          byteLength: byteLen,
        });
      } else {
        chainWarnings.push('Clúster inicial borrado excede los límites del volumen.');
      }
      return {runs, chainWarnings};
    }

    const visited = new Set<number>();
    let curr = startCluster;
    let steps = 0;
    while (curr >= 2 && curr < 0x0ffffff8 && steps < MAX_CLUSTER_CHAIN) {
      if (visited.has(curr)) {
        chainWarnings.push(`Ciclo infinito detectado en tabla FAT (clúster ${curr}); recorrido detenido de forma segura.`);
        break;
      }
      visited.add(curr);
      steps++;

      const byteOff = clusterToByteOffset(curr);
      if (byteOff + bytesPerCluster > partOffsetBytes + partition.sizeBytes) {
        chainWarnings.push(`Cadena FAT apunta fuera de los límites del volumen (clúster ${curr}).`);
        break;
      }
      runs.push({
        lcn: curr,
        clusterCount: 1,
        byteOffset: byteOff,
        byteLength: bytesPerCluster,
      });

      if (curr >= totalFatEntries) break;
      curr = fatBuf.readUInt32LE(curr * 4) & 0x0fffffff;
    }
    return {runs, chainWarnings};
  };

  const visitedDirs = new Set<number>();
  let totalEntriesScanned = 0;

  const scanDirectory = (dirCluster: number, parentPath: string, parentId: string): void => {
    if (visitedDirs.has(dirCluster) || totalEntriesScanned >= MAX_DIR_ENTRIES) return;
    visitedDirs.add(dirCluster);

    const {runs, chainWarnings} = collectClusterChain(dirCluster, bytesPerCluster, false);
    warnings.push(...chainWarnings);

    let lfnStack: string[] = [];
    for (const run of runs) {
      const clusterData = device.readAt(run.byteOffset, run.byteLength, 'FAT32_READ_DIR', 1);
      for (let off = 0; off + 32 <= clusterData.length; off += 32) {
        if (totalEntriesScanned >= MAX_DIR_ENTRIES) break;
        totalEntriesScanned++;

        const entry = clusterData.subarray(off, off + 32);
        const firstByte = entry[0];
        if (firstByte === 0x00) return;

        const attr = entry[11];
        if (attr === 0x0f) {
          // LFN entry (may also have 0xE5 if deleted)
          lfnStack.unshift(decodeLfnSegment(entry));
          continue;
        }

        // Volume label
        if ((attr & 0x08) !== 0) {
          lfnStack = [];
          continue;
        }

        const isDeleted = firstByte === 0xe5;
        const shortName = decodeShort83Name(entry.subarray(0, 11), isDeleted);
        if (shortName === '.' || shortName === '..') {
          lfnStack = [];
          continue;
        }

        const fullName = lfnStack.length > 0 ? lfnStack.join('') : shortName;
        lfnStack = [];

        const isDirectory = (attr & 0x10) !== 0;
        const clusterHigh = entry.readUInt16LE(20);
        const clusterLow = entry.readUInt16LE(26);
        const startCluster = ((clusterHigh << 16) | clusterLow) >>> 0;
        const fileSize = entry.readUInt32LE(28);
        const createdUtc = decodeDosDateTime(entry.readUInt16LE(16), entry.readUInt16LE(14));
        const modifiedUtc = decodeDosDateTime(entry.readUInt16LE(24), entry.readUInt16LE(22));

        const fullPath = parentPath === '/' ? `/${fullName}` : `${parentPath}/${fullName}`;
        const recordId = `FAT32#${startCluster || off}`;

        const entryRuns =
          !isDirectory && startCluster >= 2
            ? collectClusterChain(startCluster, fileSize, isDeleted)
            : {runs: [], chainWarnings: []};

        let confidence: RecoveryConfidence = 'ALTA';
        let reason = 'Archivo FAT32 activo con cadena de clústeres íntegra.';
        if (isDeleted) {
          if (startCluster < 2) {
            confidence = 'NULA';
            reason = 'Entrada borrada con clúster inicial borrado/cero.';
          } else if (trimLikely) {
            confidence = 'BAJA';
            reason = 'Entrada FAT32 borrada en unidad flash/SSD con posible TRIM.';
          } else {
            confidence = 'MEDIA';
            reason =
              'Entrada 0xE5 borrada con clúster inicial intacto (recuperación contigua estimada sin tabla FAT).';
          }
        }

        files.push({
          partitionIndex: partition.partitionIndex,
          filesystemType: 'FAT32',
          recordId,
          parentRecordId: parentId,
          name: fullName,
          fullPath,
          isDirectory,
          isDeleted,
          sizeBytes: isDirectory ? 0 : fileSize,
          createdUtc,
          modifiedUtc,
          recoveryConfidence: confidence,
          confidenceReason: reason,
          isResident: false,
          dataRuns: entryRuns.runs,
          warnings: entryRuns.chainWarnings,
        });

        if (isDirectory && !isDeleted && startCluster >= 2) {
          scanDirectory(startCluster, fullPath, recordId);
        }
      }
    }
  };

  scanDirectory(rootCluster, '/', `FAT32#${rootCluster}`);
  return {files, warnings};
}

export function parseExfatPartition(
  device: ReadOnlyBlockDevice,
  partition: PartitionInfo,
  trimLikely: boolean,
): {files: RecoveredFileEntry[]; warnings: string[]} {
  const warnings: string[] = [];
  const files: RecoveredFileEntry[] = [];

  const partOffsetBytes = partition.startLba * device.sectorSize;
  const vbr = device.readSectors(partition.startLba, 1, 'EXFAT_READ_VBR', 1);
  if (vbr.length < 512 || vbr.subarray(3, 11).toString('ascii') !== 'EXFAT   ') {
    warnings.push('Cabecera VBR exFAT inválida.');
    return {files, warnings};
  }

  const fatOffsetSectors = vbr.readUInt32LE(80);
  const fatLengthSectors = vbr.readUInt32LE(84);
  const clusterHeapOffsetSectors = vbr.readUInt32LE(88);
  const clusterCount = vbr.readUInt32LE(92);
  const rootDirCluster = vbr.readUInt32LE(96);
  const bytesPerSectorShift = vbr[108];
  const sectorsPerClusterShift = vbr[109];

  if (bytesPerSectorShift < 9 || bytesPerSectorShift > 12 || sectorsPerClusterShift > 25) {
    warnings.push('Desplazamientos de sector/clúster inválidos en VBR exFAT.');
    return {files, warnings};
  }

  const bytesPerSector = 1 << bytesPerSectorShift;
  const sectorsPerCluster = 1 << sectorsPerClusterShift;
  const bytesPerCluster = bytesPerSector * sectorsPerCluster;
  const fatOffsetBytes = partOffsetBytes + fatOffsetSectors * bytesPerSector;
  const clusterHeapOffsetBytes = partOffsetBytes + clusterHeapOffsetSectors * bytesPerSector;

  const fatBuf = device.readAt(
    fatOffsetBytes,
    Math.min(fatLengthSectors * bytesPerSector, 8 * 1024 * 1024),
    'EXFAT_READ_FAT',
    1,
  );
  const maxFatIdx = Math.floor(fatBuf.length / 4);

  const clusterToByteOffset = (cluster: number): number =>
    clusterHeapOffsetBytes + (cluster - 2) * bytesPerCluster;

  const collectRuns = (
    firstCluster: number,
    dataLength: number,
    noFatChain: boolean,
    isDeleted: boolean,
  ): {runs: DataRunExtent[]; runWarnings: string[]} => {
    const runs: DataRunExtent[] = [];
    const runWarnings: string[] = [];
    if (firstCluster < 2 || firstCluster > clusterCount + 1) {
      if (dataLength > 0) runWarnings.push(`Clúster inicial exFAT fuera de rango (${firstCluster}).`);
      return {runs, runWarnings};
    }

    if (noFatChain || isDeleted) {
      const needed = Math.max(1, Math.ceil(dataLength / bytesPerCluster));
      const byteOff = clusterToByteOffset(firstCluster);
      const byteLen = needed * bytesPerCluster;
      if (byteOff + byteLen <= partOffsetBytes + partition.sizeBytes) {
        runs.push({
          lcn: firstCluster,
          clusterCount: needed,
          byteOffset: byteOff,
          byteLength: byteLen,
        });
      } else {
        runWarnings.push('Extensión contigua exFAT excede los límites del volumen.');
      }
      return {runs, runWarnings};
    }

    const visited = new Set<number>();
    let curr = firstCluster;
    let steps = 0;
    while (curr >= 2 && curr < 0xfffffff8 && steps < MAX_CLUSTER_CHAIN) {
      if (visited.has(curr)) {
        runWarnings.push(`Ciclo infinito detectado en cadena FAT exFAT (clúster ${curr}); detenido de forma segura.`);
        break;
      }
      visited.add(curr);
      steps++;
      const byteOff = clusterToByteOffset(curr);
      if (byteOff + bytesPerCluster > partOffsetBytes + partition.sizeBytes) {
        runWarnings.push(`Clúster exFAT fuera de límites (${curr}).`);
        break;
      }
      runs.push({
        lcn: curr,
        clusterCount: 1,
        byteOffset: byteOff,
        byteLength: bytesPerCluster,
      });
      if (curr >= maxFatIdx) break;
      curr = fatBuf.readUInt32LE(curr * 4);
    }
    return {runs, runWarnings};
  };

  const visitedDirs = new Set<number>();
  let totalEntries = 0;

  const scanExfatDir = (dirCluster: number, parentPath: string, parentId: string): void => {
    if (visitedDirs.has(dirCluster) || totalEntries >= MAX_DIR_ENTRIES) return;
    visitedDirs.add(dirCluster);

    const dirRuns = collectRuns(dirCluster, bytesPerCluster, false, false);
    warnings.push(...dirRuns.runWarnings);

    const allDirBytes = Buffer.concat(
      dirRuns.runs.map((r) => device.readAt(r.byteOffset, r.byteLength, 'EXFAT_READ_DIR', 1)),
    );

    let i = 0;
    while (i + 32 <= allDirBytes.length && totalEntries < MAX_DIR_ENTRIES) {
      totalEntries++;
      const entry = allDirBytes.subarray(i, i + 32);
      const entryType = entry[0];
      if (entryType === 0x00) break;

      const isActiveFile = entryType === 0x85;
      const isDeletedFile = entryType === 0x05;

      if (!isActiveFile && !isDeletedFile) {
        i += 32;
        continue;
      }

      const secondaryCount = entry[1];
      const fileAttribs = entry.readUInt16LE(4);
      const isDirectory = (fileAttribs & 0x10) !== 0;
      const createdUtc = decodeDosDateTime(entry.readUInt16LE(10), entry.readUInt16LE(8));
      const modifiedUtc = decodeDosDateTime(entry.readUInt16LE(14), entry.readUInt16LE(12));

      if (secondaryCount < 2 || i + (1 + secondaryCount) * 32 > allDirBytes.length) {
        warnings.push(`Conjunto de entradas exFAT truncado en desplazamiento ${i} (secondaryCount=${secondaryCount}); omitido de forma segura.`);
        i += 32;
        continue;
      }

      const streamEntry = allDirBytes.subarray(i + 32, i + 64);
      const expectedStreamType = isActiveFile ? 0xc0 : 0x40;
      if (streamEntry[0] !== expectedStreamType) {
        warnings.push(`Stream Extension exFAT inesperado (0x${streamEntry[0].toString(16)}) en desplazamiento ${i + 32}.`);
        i += 32;
        continue;
      }

      const genFlags = streamEntry[1];
      const noFatChain = (genFlags & 0x02) !== 0;
      const nameLength = streamEntry[3];
      const firstCluster = streamEntry.readUInt32LE(20);
      const dataLength = Number(streamEntry.readBigUInt64LE(24));

      let decodedName = '';
      const expectedNameType = isActiveFile ? 0xc1 : 0x41;
      for (let s = 2; s <= secondaryCount; s++) {
        const nameEntry = allDirBytes.subarray(i + s * 32, i + (s + 1) * 32);
        if (nameEntry[0] === expectedNameType) {
          decodedName += nameEntry.subarray(2, 32).toString('utf16le');
        }
      }
      decodedName = decodedName.slice(0, nameLength);

      const fullPath = parentPath === '/' ? `/${decodedName}` : `${parentPath}/${decodedName}`;
      const recordId = `EXFAT#${firstCluster || i}`;
      const runInfo = !isDirectory
        ? collectRuns(firstCluster, dataLength, noFatChain, isDeletedFile)
        : {runs: [], runWarnings: []};

      let confidence: RecoveryConfidence = 'ALTA';
      let reason = 'Archivo exFAT activo con entrada íntegra.';
      if (isDeletedFile) {
        if (firstCluster < 2) {
          confidence = 'NULA';
          reason = 'Entrada exFAT borrada sin clúster inicial.';
        } else if (trimLikely) {
          confidence = 'BAJA';
          reason = 'Entrada exFAT borrada en almacenamiento flash/SD con posible TRIM.';
        } else {
          confidence = noFatChain ? 'ALTA' : 'MEDIA';
          reason = noFatChain
            ? 'Entrada exFAT borrada contigua (NoFatChain=1); datos recuperables mientras no se sobrescriban.'
            : 'Entrada exFAT borrada con recuperación contigua estimada.';
        }
      }

      files.push({
        partitionIndex: partition.partitionIndex,
        filesystemType: 'EXFAT',
        recordId,
        parentRecordId: parentId,
        name: decodedName || '(sin_nombre)',
        fullPath,
        isDirectory,
        isDeleted: isDeletedFile,
        sizeBytes: isDirectory ? 0 : dataLength,
        createdUtc,
        modifiedUtc,
        recoveryConfidence: confidence,
        confidenceReason: reason,
        isResident: false,
        dataRuns: runInfo.runs,
        warnings: runInfo.runWarnings,
      });

      if (isDirectory && !isDeletedFile && firstCluster >= 2) {
        scanExfatDir(firstCluster, fullPath, recordId);
      }

      i += (1 + secondaryCount) * 32;
    }
  };

  scanExfatDir(rootDirCluster, '/', `EXFAT#${rootDirCluster}`);
  return {files, warnings};
}

export function extractClusterRunsContent(
  device: ReadOnlyBlockDevice,
  entry: RecoveredFileEntry,
): Buffer {
  if (entry.dataRuns.length === 0 || entry.sizeBytes === 0) {
    return Buffer.alloc(0);
  }
  const chunks: Buffer[] = [];
  let remaining = entry.sizeBytes;
  for (const run of entry.dataRuns) {
    if (remaining <= 0) break;
    const toRead = Math.min(remaining, run.byteLength);
    const data = device.readAt(run.byteOffset, toRead, 'EXTRACT_CLUSTER_RUN', 1);
    chunks.push(data);
    remaining -= data.length;
  }
  return Buffer.concat(chunks).subarray(0, entry.sizeBytes);
}
