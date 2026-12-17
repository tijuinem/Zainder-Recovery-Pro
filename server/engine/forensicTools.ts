import path from 'node:path';
import type {
  AuditLogEntry,
  DiskDevice,
  DiskEntropySegment,
  FileCategory,
  RawSearchMatch,
  RecoveredFileEntry,
} from '../../shared/contract.ts';
import {ReadOnlyBlockDevice} from './readOnlyDevice.ts';

export function classifyFileCategory(fileName: string, isDirectory: boolean): FileCategory {
  if (isDirectory) return 'OTRO';
  const ext = path.extname(fileName).toLowerCase();
  if (['.pdf', '.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx', '.txt', '.csv', '.md', '.rtf', '.odt'].includes(ext)) {
    return 'DOCUMENTO';
  }
  if (['.png', '.jpg', '.jpeg', '.gif', '.bmp', '.webp', '.tiff', '.svg', '.raw', '.heic'].includes(ext)) {
    return 'IMAGEN';
  }
  if (['.mp4', '.mov', '.avi', '.mkv', '.mp3', '.wav', '.flac', '.aac', '.m4a'].includes(ext)) {
    return 'AUDIO_VIDEO';
  }
  if (['.zip', '.rar', '.7z', '.tar', '.gz', '.bz2', '.xz'].includes(ext)) {
    return 'COMPRIMIDO';
  }
  if (['.db', '.sqlite', '.sqlite3', '.mdb', '.accdb', '.sql', '.json', '.xml'].includes(ext)) {
    return 'BASE_DATOS';
  }
  if (['.exe', '.dll', '.sys', '.elf', '.bin', '.msi', '.bat', '.sh', '.log'].includes(ext)) {
    return 'SISTEMA';
  }
  return 'OTRO';
}

export function detectHeaderSignatureLabel(header: Buffer): string | null {
  if (header.length < 4) return null;
  if (header.length >= 8 && header.subarray(0, 8).equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))) {
    return 'PNG';
  }
  if (header[0] === 0xff && header[1] === 0xd8 && header[2] === 0xff) return 'JPEG';
  if (header.subarray(0, 4).toString('ascii') === '%PDF') return 'PDF';
  if (header.subarray(0, 6).toString('ascii') === 'GIF87a' || header.subarray(0, 6).toString('ascii') === 'GIF89a') {
    return 'GIF';
  }
  if (header.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) return 'ZIP/Office';
  if (header.length >= 16 && header.subarray(0, 16).toString('ascii') === 'SQLite format 3\x00') return 'SQLITE';
  if (header[0] === 0x4d && header[1] === 0x5a) return 'EXE/DLL (MZ)';
  if (header.subarray(0, 4).equals(Buffer.from([0x7f, 0x45, 0x4c, 0x46]))) return 'ELF';
  if (header.length >= 12 && header.subarray(0, 4).toString('ascii') === 'RIFF') {
    const sub = header.subarray(8, 12).toString('ascii');
    if (sub === 'WAVE') return 'WAV';
    if (sub === 'AVI ') return 'AVI';
  }
  return null;
}

export function enrichFilesWithForensicMetadata(
  device: ReadOnlyBlockDevice,
  files: RecoveredFileEntry[],
): RecoveredFileEntry[] {
  return files.map((f) => {
    const category = classifyFileCategory(f.name, f.isDirectory);
    if (f.isDirectory || f.sizeBytes < 8) {
      return {...f, category};
    }

    let sampleHeader: Buffer = Buffer.alloc(0);
    if (f.isResident && f.residentBase64) {
      sampleHeader = Buffer.from(f.residentBase64, 'base64').subarray(0, 16);
    } else if (f.dataRuns.length > 0 && f.recoveryConfidence !== 'NULA') {
      sampleHeader = device.readAt(f.dataRuns[0].byteOffset, Math.min(16, f.sizeBytes), 'CHECK_FILE_MAGIC', 1);
    }

    const detectedMagic = detectHeaderSignatureLabel(sampleHeader);
    const ext = path.extname(f.name).toLowerCase();
    let mismatch: string | undefined;

    if (detectedMagic) {
      if (detectedMagic === 'EXE/DLL (MZ)' && !['.exe', '.dll', '.sys', '.msi', '.com'].includes(ext)) {
        mismatch = `Discrepancia crítica: extensión "${ext}" pero cabecera ejecutable MZ/PE.`;
      } else if (detectedMagic === 'PDF' && ext && ext !== '.pdf') {
        mismatch = `Discrepancia de tipo: extensión "${ext}" pero firma interna %PDF.`;
      } else if (detectedMagic === 'PNG' && ext && ext !== '.png') {
        mismatch = `Extensión "${ext}" no coincide con cabecera PNG.`;
      } else if (detectedMagic === 'JPEG' && ext && ext !== '.jpg' && ext !== '.jpeg') {
        mismatch = `Extensión "${ext}" no coincide con cabecera JPEG.`;
      }
    }

    return {
      ...f,
      category,
      detectedSignatureMismatch: mismatch,
    };
  });
}

function parseHexPattern(query: string): Buffer | null {
  const cleaned = query.replace(/[^0-9a-fA-F]/g, '');
  if (cleaned.length < 2 || cleaned.length % 2 !== 0) return null;
  return Buffer.from(cleaned, 'hex');
}

export function searchRawDiskOperation(
  sessionId: string,
  device: DiskDevice,
  options: {
    query: string;
    encoding: 'ASCII' | 'UTF16LE' | 'HEX';
    maxMatches?: number;
    scanPathOverride?: string;
  },
): {matches: RawSearchMatch[]; scannedBytes: number; auditLogs: AuditLogEntry[]} {
  const trimmed = options.query.trim();
  if (!trimmed) {
    return {matches: [], scannedBytes: 0, auditLogs: []};
  }

  let needle: Buffer | null = null;
  if (options.encoding === 'HEX') {
    needle = parseHexPattern(trimmed);
  } else if (options.encoding === 'UTF16LE') {
    needle = Buffer.from(trimmed, 'utf16le');
  } else {
    needle = Buffer.from(trimmed, 'utf8');
  }

  if (!needle || needle.length === 0) {
    return {matches: [], scannedBytes: 0, auditLogs: []};
  }

  const maxMatches = Math.min(200, Math.max(1, options.maxMatches ?? 50));
  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(options.scanPathOverride ?? device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    const scanBytes = Math.min(blockDevice.sizeBytes, 16 * 1024 * 1024);
    const buf = blockDevice.readAt(0, scanBytes, 'RAW_BINARY_SEARCH', 4);
    const matches: RawSearchMatch[] = [];

    let pos = 0;
    while (matches.length < maxMatches && pos < buf.length) {
      const idx = buf.indexOf(needle, pos);
      if (idx < 0) break;

      const ctxStart = Math.max(0, idx - 8);
      const ctxEnd = Math.min(buf.length, idx + needle.length + 24);
      const snippet = buf.subarray(ctxStart, ctxEnd);
      const snippetAscii = Array.from(snippet)
        .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
        .join('');
      const snippetHex = Array.from(snippet.subarray(0, 16))
        .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
        .join(' ');

      matches.push({
        matchIndex: matches.length + 1,
        lba: Math.floor(idx / device.sectorSize),
        byteOffset: idx,
        encoding: options.encoding,
        snippetAscii,
        snippetHex,
      });
      pos = idx + Math.max(1, needle.length);
    }

    blockDevice.recordAudit(
      4,
      'SEARCH_RAW_DISK',
      0,
      scanBytes,
      'OK',
      `Búsqueda ${options.encoding} ("${trimmed.slice(0, 32)}"): ${matches.length} coincidencia(s) en ${scanBytes} bytes.`,
    );

    return {matches, scannedBytes: scanBytes, auditLogs: blockDevice.drainAuditLogs()};
  } finally {
    blockDevice.close();
  }
}

export function computeDiskEntropyOperation(
  sessionId: string,
  device: DiskDevice,
  options?: {segmentCount?: number; scanPathOverride?: string},
): {segments: DiskEntropySegment[]; averageEntropy: number; auditLogs: AuditLogEntry[]} {
  const auditLogs: AuditLogEntry[] = [];
  const blockDevice = ReadOnlyBlockDevice.open(options?.scanPathOverride ?? device.sourcePath, {
    sectorSize: device.sectorSize,
    knownSizeBytes: device.capacityBytes,
    sessionId,
    targetLabel: device.displayName,
    auditSink: auditLogs,
  });

  try {
    const scanBytes = Math.min(blockDevice.sizeBytes, 16 * 1024 * 1024);
    const buf = blockDevice.readAt(0, scanBytes, 'COMPUTE_SHANNON_ENTROPY', 4);
    const targetSegs = Math.min(96, Math.max(16, options?.segmentCount ?? 64));
    const totalSectors = Math.max(1, Math.floor(buf.length / device.sectorSize));
    const actualSegs = Math.min(targetSegs, totalSectors);
    const segments: DiskEntropySegment[] = [];
    let entropySum = 0;

    for (let i = 0; i < actualSegs; i++) {
      const startLba = Math.floor((i * totalSectors) / actualSegs);
      const endLba = Math.max(startLba, Math.floor(((i + 1) * totalSectors) / actualSegs) - 1);
      const byteStart = startLba * device.sectorSize;
      const byteEnd = Math.min(buf.length, (endLba + 1) * device.sectorSize);
      const slice = buf.subarray(byteStart, byteEnd);
      const len = slice.length;
      if (len === 0) continue;

      const counts = new Uint32Array(256);
      for (let k = 0; k < len; k++) {
        counts[slice[k]]++;
      }

      let entropy = 0;
      for (let b = 0; b < 256; b++) {
        const c = counts[b];
        if (c === 0) continue;
        const p = c / len;
        entropy -= p * Math.log2(p);
      }

      const zeroRatio = counts[0] / len;
      const rounded = Number(entropy.toFixed(3));
      entropySum += rounded;

      let classification: DiskEntropySegment['classification'] = 'BINARY_MEDIA';
      if (zeroRatio >= 0.995) classification = 'ZERO_TRIM';
      else if (rounded >= 7.35) classification = 'ENCRYPTED_COMPRESSED';
      else if (rounded <= 5.5) classification = 'LOW_STRUCTURED';

      segments.push({
        segmentIndex: i,
        startLba,
        endLba,
        shannonEntropy: rounded,
        zeroRatio: Number(zeroRatio.toFixed(3)),
        classification,
      });
    }

    const averageEntropy = segments.length > 0 ? Number((entropySum / segments.length).toFixed(3)) : 0;
    blockDevice.recordAudit(
      4,
      'DISK_SHANNON_ENTROPY',
      0,
      buf.length,
      'OK',
      `Mapa de entropía Shannon calculado en ${segments.length} segmentos (media=${averageEntropy} bits/byte).`,
    );

    return {segments, averageEntropy, auditLogs: blockDevice.drainAuditLogs()};
  } finally {
    blockDevice.close();
  }
}
