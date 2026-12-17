import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {AuditLogEntry, SectorHexDump} from '../../shared/contract.ts';

export class ReadOnlyEngineError extends Error {
  public readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'ReadOnlyEngineError';
    this.code = code;
  }
}

export class ReadOnlyBlockDevice {
  private readonly fd: number;
  public readonly filePath: string;
  public readonly sizeBytes: number;
  public readonly sectorSize: number;
  public readonly totalSectors: number;
  private readonly sessionId: string;
  private readonly targetLabel: string;
  private readonly auditSink: AuditLogEntry[];
  private closed = false;

  private constructor(
    fd: number,
    filePath: string,
    sizeBytes: number,
    sectorSize: number,
    sessionId: string,
    targetLabel: string,
    auditSink: AuditLogEntry[],
  ) {
    this.fd = fd;
    this.filePath = filePath;
    this.sizeBytes = sizeBytes;
    this.sectorSize = sectorSize;
    this.totalSectors = Math.floor(sizeBytes / sectorSize);
    this.sessionId = sessionId;
    this.targetLabel = targetLabel;
    this.auditSink = auditSink;
  }

  public static open(
    filePath: string,
    options: {
      sectorSize?: number;
      knownSizeBytes?: number;
      sessionId: string;
      targetLabel: string;
      auditSink?: AuditLogEntry[];
    },
  ): ReadOnlyBlockDevice {
    const resolved = path.resolve(filePath);
    if (!fs.existsSync(resolved)) {
      throw new ReadOnlyEngineError('DEVICE_NOT_FOUND', `Dispositivo o imagen no encontrada: ${resolved}`);
    }
    const stat = fs.statSync(resolved);
    const isBlock = typeof stat.isBlockDevice === 'function' && stat.isBlockDevice();
    if (!stat.isFile() && !isBlock) {
      throw new ReadOnlyEngineError('DEVICE_NOT_FOUND', `La ruta no corresponde a un dispositivo o imagen legible.`);
    }

    // Strict read-only open ('r' -> O_RDONLY). Never 'r+', 'w', or 'a'.
    const fd = fs.openSync(resolved, 'r');
    const sectorSize = options.sectorSize && options.sectorSize >= 512 ? options.sectorSize : 512;
    const effectiveSize = stat.size > 0 ? stat.size : Math.max(0, options.knownSizeBytes ?? 0);
    const sink = options.auditSink ?? [];
    sink.push({
      sessionId: options.sessionId,
      timestamp: new Date().toISOString(),
      level: 0,
      operation: 'OPEN_READ_ONLY',
      targetDevice: options.targetLabel,
      offsetLba: 0,
      lengthBytes: 0,
      status: 'OK',
      detail: `Apertura estricta en modo O_RDONLY (${effectiveSize} bytes, sector ${sectorSize}B${isBlock ? ', bloque directo OS' : ''}).`,
    });

    return new ReadOnlyBlockDevice(
      fd,
      resolved,
      effectiveSize,
      sectorSize,
      options.sessionId,
      options.targetLabel,
      sink,
    );
  }

  public writeAt(): never {
    this.recordAudit(1, 'WRITE_BLOCKED', 0, 0, 'BLOCKED', 'Intento de escritura bloqueado por política de solo lectura.');
    throw new ReadOnlyEngineError(
      'READ_ONLY_VIOLATION',
      'Operación de escritura bloqueada: el dispositivo origen es estrictamente de solo lectura.',
    );
  }

  public readAt(offset: number, length: number, operationLabel = 'READ_BLOCK', level = 1): Buffer {
    if (this.closed) {
      throw new ReadOnlyEngineError('INTERNAL_ERROR', 'El descriptor de dispositivo ya fue cerrado.');
    }
    if (!Number.isFinite(offset) || !Number.isFinite(length) || offset < 0 || length < 0) {
      this.recordAudit(level, operationLabel, 0, 0, 'ERROR', `Rango inválido offset=${offset} length=${length}`);
      throw new ReadOnlyEngineError('BOUNDS_EXCEEDED', 'Offset o longitud negativa/inválida.');
    }
    if (length === 0) {
      return Buffer.alloc(0);
    }
    if (offset >= this.sizeBytes) {
      this.recordAudit(
        level,
        operationLabel,
        Math.floor(offset / this.sectorSize),
        length,
        'WARN',
        `Lectura fuera de límite del dispositivo (offset=${offset} >= size=${this.sizeBytes}).`,
      );
      return Buffer.alloc(0);
    }

    const maxReadable = Math.min(length, this.sizeBytes - offset, 16 * 1024 * 1024);
    const buffer = Buffer.allocUnsafe(maxReadable);
    let totalRead = 0;
    while (totalRead < maxReadable) {
      const n = fs.readSync(this.fd, buffer, totalRead, maxReadable - totalRead, offset + totalRead);
      if (n <= 0) break;
      totalRead += n;
    }

    const slice = totalRead === maxReadable ? buffer : buffer.subarray(0, totalRead);
    this.recordAudit(
      level,
      operationLabel,
      Math.floor(offset / this.sectorSize),
      slice.length,
      'OK',
      `Lectura segura LBA ${Math.floor(offset / this.sectorSize)} (${slice.length} bytes).`,
    );
    return slice;
  }

  public readSectors(lba: number, count: number, operationLabel = 'READ_SECTORS', level = 1): Buffer {
    if (!Number.isInteger(lba) || !Number.isInteger(count) || lba < 0 || count <= 0) {
      return Buffer.alloc(0);
    }
    const clampedCount = Math.min(count, 4096);
    return this.readAt(lba * this.sectorSize, clampedCount * this.sectorSize, operationLabel, level);
  }

  public readSectorHexDump(lba: number, sectorCount = 1): SectorHexDump {
    const safeCount = Math.max(1, Math.min(sectorCount, 4));
    const byteOffset = lba * this.sectorSize;
    const buf = this.readSectors(lba, safeCount, 'INSPECT_SECTOR_HEX', 1);
    const hexLines: SectorHexDump['hexLines'] = [];

    for (let i = 0; i < buf.length; i += 16) {
      const chunk = buf.subarray(i, Math.min(i + 16, buf.length));
      const offsetHex = (byteOffset + i).toString(16).toUpperCase().padStart(8, '0');
      const bytesHex = Array.from(chunk)
        .map((b) => b.toString(16).toUpperCase().padStart(2, '0'))
        .join(' ')
        .padEnd(47, ' ');
      const ascii = Array.from(chunk)
        .map((b) => (b >= 0x20 && b <= 0x7e ? String.fromCharCode(b) : '.'))
        .join('');
      hexLines.push({offsetHex, bytesHex, ascii});
    }

    const detectedSignatures: string[] = [];
    if (buf.length >= 512 && buf.readUInt16LE(510) === 0xaa55) {
      detectedSignatures.push('0x55AA Boot/MBR Signature');
    }
    if (buf.length >= 8 && buf.subarray(0, 8).toString('ascii') === 'EFI PART') {
      detectedSignatures.push('GPT Header (EFI PART)');
    }
    if (buf.length >= 11 && buf.subarray(3, 11).toString('ascii') === 'NTFS    ') {
      detectedSignatures.push('NTFS Volume Boot Record');
    }
    if (buf.length >= 11 && buf.subarray(3, 11).toString('ascii') === '-FVE-FS-') {
      detectedSignatures.push('BitLocker FVE Volume Header');
    }
    if (buf.length >= 11 && buf.subarray(3, 11).toString('ascii') === 'EXFAT   ') {
      detectedSignatures.push('exFAT Volume Boot Record');
    }
    if (buf.length >= 90 && buf.subarray(82, 90).toString('ascii') === 'FAT32   ') {
      detectedSignatures.push('FAT32 Boot Sector');
    }
    if (buf.length >= 4 && buf.subarray(0, 4).toString('ascii') === 'FILE') {
      detectedSignatures.push('NTFS MFT Record (FILE)');
    }

    return {
      lba,
      sectorSize: this.sectorSize,
      byteOffset,
      bytesRead: buf.length,
      hexLines,
      detectedSignatures,
    };
  }

  public recordAudit(
    level: number,
    operation: string,
    offsetLba: number,
    lengthBytes: number,
    status: AuditLogEntry['status'],
    detail: string,
  ): void {
    this.auditSink.push({
      sessionId: this.sessionId,
      timestamp: new Date().toISOString(),
      level,
      operation,
      targetDevice: this.targetLabel,
      offsetLba,
      lengthBytes,
      status,
      detail,
    });
  }

  public drainAuditLogs(): AuditLogEntry[] {
    return this.auditSink.splice(0, this.auditSink.length);
  }

  public close(): void {
    if (!this.closed) {
      fs.closeSync(this.fd);
      this.closed = true;
    }
  }
}

export function computeFileSha256(filePath: string): string {
  const hash = crypto.createHash('sha256');
  const fd = fs.openSync(filePath, 'r');
  try {
    const buf = Buffer.allocUnsafe(64 * 1024);
    let offset = 0;
    while (true) {
      const read = fs.readSync(fd, buf, 0, buf.length, offset);
      if (read <= 0) break;
      hash.update(buf.subarray(0, read));
      offset += read;
    }
    return hash.digest('hex');
  } finally {
    fs.closeSync(fd);
  }
}

export function ensurePathInsideBase(baseDir: string, candidatePath: string): string {
  const resolvedBase = path.resolve(baseDir);
  const resolvedCandidate = path.resolve(candidatePath);
  if (
    resolvedCandidate !== resolvedBase &&
    !resolvedCandidate.startsWith(resolvedBase + path.sep)
  ) {
    throw new ReadOnlyEngineError('BOUNDS_EXCEEDED', 'Ruta fuera del directorio permitido.');
  }
  return resolvedCandidate;
}
