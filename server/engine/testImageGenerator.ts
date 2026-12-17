import fs from 'node:fs';
import path from 'node:path';
import type {DiskDevice} from '../../shared/contract.ts';
import type {DeviceHardwareProfile} from './triage.ts';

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

function encodeGuidLE(guidStr: string): Buffer {
  const parts = guidStr.split('-');
  const buf = Buffer.alloc(16);
  buf.writeUInt32LE(parseInt(parts[0], 16), 0);
  buf.writeUInt16LE(parseInt(parts[1], 16), 4);
  buf.writeUInt16LE(parseInt(parts[2], 16), 6);
  Buffer.from(parts[3], 'hex').copy(buf, 8);
  Buffer.from(parts[4], 'hex').copy(buf, 10);
  return buf;
}

function writeProtectiveMbrAndGpt(
  img: Buffer,
  totalSectors: number,
  partitions: Array<{name: string; typeGuid: string; firstLba: number; lastLba: number}>,
): void {
  // LBA 0: Protective MBR
  img[446 + 4] = 0xee;
  img.writeUInt32LE(1, 446 + 8);
  img.writeUInt32LE(Math.min(totalSectors - 1, 0xffffffff), 446 + 12);
  img.writeUInt16LE(0xaa55, 510);

  // LBA 2..33: Partition entries (128 entries * 128 bytes = 16384 bytes = 32 sectors)
  const entryTable = Buffer.alloc(128 * 128);
  partitions.forEach((p, idx) => {
    const off = idx * 128;
    encodeGuidLE(p.typeGuid).copy(entryTable, off);
    encodeGuidLE('11111111-2222-3333-4444-55555555550' + idx).copy(entryTable, off + 16);
    entryTable.writeBigUInt64LE(BigInt(p.firstLba), off + 32);
    entryTable.writeBigUInt64LE(BigInt(p.lastLba), off + 40);
    const nameBuf = Buffer.from(p.name, 'utf16le');
    nameBuf.copy(entryTable, off + 56, 0, Math.min(nameBuf.length, 72));
  });
  entryTable.copy(img, 2 * 512);

  // LBA 1: GPT Header
  const header = Buffer.alloc(512);
  header.write('EFI PART', 0, 'ascii');
  header.writeUInt32LE(0x00010000, 8);
  header.writeUInt32LE(92, 12);
  header.writeBigUInt64LE(1n, 24);
  header.writeBigUInt64LE(BigInt(totalSectors - 1), 32);
  header.writeBigUInt64LE(34n, 40);
  header.writeBigUInt64LE(BigInt(totalSectors - 34), 48);
  encodeGuidLE('AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE').copy(header, 56);
  header.writeBigUInt64LE(2n, 72);
  header.writeUInt32LE(128, 80);
  header.writeUInt32LE(128, 84);
  header.writeUInt32LE(crc32(entryTable), 88);
  const headerCrc = crc32(header.subarray(0, 92));
  header.writeUInt32LE(headerCrc, 16);
  header.copy(img, 512);
}

function buildMftRecord(
  recordNum: number,
  options: {
    inUse: boolean;
    isDirectory: boolean;
    parentRecordNum: number;
    name: string;
    residentContent?: Buffer;
    nonResidentRun?: {lcn: number; clusterCount: number; fileSize: number};
  },
): Buffer {
  const rec = Buffer.alloc(1024);
  rec.write('FILE', 0, 'ascii');
  const usaOffset = 48;
  const usaCount = 3; // 1 USN + 2 sector words (1024 / 512 = 2)
  rec.writeUInt16LE(usaOffset, 4);
  rec.writeUInt16LE(usaCount, 6);
  rec.writeUInt16LE(56, 20); // First attribute offset
  rec.writeUInt16LE((options.inUse ? 0x01 : 0x00) | (options.isDirectory ? 0x02 : 0x00), 22);
  rec.writeUInt32LE(1024, 28);
  rec.writeUInt32LE(recordNum, 44);

  // USN
  const usn = 0x0001 + (recordNum % 20);
  rec.writeUInt16LE(usn, usaOffset);
  rec.writeUInt16LE(0x0000, usaOffset + 2);
  rec.writeUInt16LE(0x0000, usaOffset + 4);

  let off = 56;

  // 0x10 $STANDARD_INFORMATION (resident)
  const siLen = 72;
  rec.writeUInt32LE(0x10, off);
  rec.writeUInt32LE(siLen, off + 4);
  rec[off + 8] = 0; // resident
  rec.writeUInt32LE(48, off + 16);
  rec.writeUInt16LE(24, off + 20);
  // Windows FILETIME for 2026-11-20T12:00:00Z -> ~134081136000000000n
  const ft = 134081136000000000n + BigInt(recordNum * 600000000);
  rec.writeBigUInt64LE(ft, off + 24);
  rec.writeBigUInt64LE(ft, off + 32);
  off += siLen;

  // 0x30 $FILE_NAME (resident)
  const nameBuf = Buffer.from(options.name, 'utf16le');
  const fnContentLen = 66 + nameBuf.length;
  const fnAttrLen = Math.ceil((24 + fnContentLen) / 8) * 8;
  rec.writeUInt32LE(0x30, off);
  rec.writeUInt32LE(fnAttrLen, off + 4);
  rec[off + 8] = 0;
  rec.writeUInt32LE(fnContentLen, off + 16);
  rec.writeUInt16LE(24, off + 20);
  const fnBody = off + 24;
  rec.writeUInt32LE(options.parentRecordNum, fnBody);
  rec.writeBigUInt64LE(ft, fnBody + 8);
  rec.writeBigUInt64LE(ft, fnBody + 16);
  const declaredSize = options.residentContent
    ? options.residentContent.length
    : options.nonResidentRun?.fileSize ?? 0;
  rec.writeBigUInt64LE(BigInt(declaredSize), fnBody + 48);
  rec[fnBody + 64] = options.name.length;
  rec[fnBody + 65] = 1; // Win32 namespace
  nameBuf.copy(rec, fnBody + 66);
  off += fnAttrLen;

  // 0x80 $DATA
  if (!options.isDirectory && options.residentContent) {
    const content = options.residentContent;
    const dataAttrLen = Math.ceil((24 + content.length) / 8) * 8;
    if (off + dataAttrLen + 8 <= 1000) {
      rec.writeUInt32LE(0x80, off);
      rec.writeUInt32LE(dataAttrLen, off + 4);
      rec[off + 8] = 0; // resident
      rec.writeUInt32LE(content.length, off + 16);
      rec.writeUInt16LE(24, off + 20);
      content.copy(rec, off + 24);
      off += dataAttrLen;
    }
  } else if (!options.isDirectory && options.nonResidentRun) {
    const {lcn, clusterCount, fileSize} = options.nonResidentRun;
    // Encode single data run: 2-byte length + 2-byte offset (header 0x22)
    const runBuf = Buffer.alloc(6);
    runBuf[0] = 0x22;
    runBuf.writeUInt16LE(clusterCount, 1);
    runBuf.writeUInt16LE(lcn, 3);
    runBuf[5] = 0x00;
    const attrLen = 64 + 8; // 72 bytes
    rec.writeUInt32LE(0x80, off);
    rec.writeUInt32LE(attrLen, off + 4);
    rec[off + 8] = 1; // non-resident
    rec.writeUInt16LE(64, off + 32); // data runs offset
    rec.writeBigUInt64LE(BigInt(fileSize), off + 48);
    runBuf.copy(rec, off + 64);
    off += attrLen;
  }

  // End marker
  rec.writeUInt32LE(0xffffffff, off);

  // Apply USA fixup words to end of both 512B sectors
  rec.writeUInt16LE(rec.readUInt16LE(510), usaOffset + 2);
  rec.writeUInt16LE(rec.readUInt16LE(1022), usaOffset + 4);
  rec.writeUInt16LE(usn, 510);
  rec.writeUInt16LE(usn, 1022);

  return rec;
}

function buildSyntheticPng(label: string): Buffer {
  // Minimal structurally valid PNG signature + IHDR + text tEXt chunk + IDAT + IEND
  const sig = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdrData = Buffer.alloc(13);
  ihdrData.writeUInt32BE(2, 0);
  ihdrData.writeUInt32BE(2, 4);
  ihdrData[8] = 8;
  ihdrData[9] = 2;
  const makeChunk = (type: string, data: Buffer): Buffer => {
    const len = Buffer.alloc(4);
    len.writeUInt32BE(data.length, 0);
    const typeBuf = Buffer.from(type, 'ascii');
    const crcBuf = Buffer.alloc(4);
    crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
    return Buffer.concat([len, typeBuf, data, crcBuf]);
  };
  const textPayload = Buffer.from(`SectorGuard\x00${label}`, 'utf8');
  const idatPayload = Buffer.from([0x78, 0x9c, 0x63, 0x60, 0x00, 0x02, 0x00, 0x00, 0x0d, 0x00, 0x01]);
  return Buffer.concat([
    sig,
    makeChunk('IHDR', ihdrData),
    makeChunk('tEXt', textPayload),
    makeChunk('IDAT', idatPayload),
    makeChunk('IEND', Buffer.alloc(0)),
  ]);
}

function buildSyntheticPdf(title: string): Buffer {
  const body =
    `%PDF-1.4\n` +
    `1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Title (${title}) >>\nendobj\n` +
    `2 0 obj\n<< /Type /Pages /Count 1 /Kids [3 0 R] >>\nendobj\n` +
    `3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] >>\nendobj\n` +
    `trailer\n<< /Root 1 0 R >>\n%%EOF\n`;
  return Buffer.from(body, 'utf8');
}

function buildSyntheticJpeg(comment: string): Buffer {
  const soi = Buffer.from([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00]);
  const comBytes = Buffer.from(comment, 'utf8');
  const comLen = Buffer.alloc(2);
  comLen.writeUInt16BE(comBytes.length + 2, 0);
  const comMarker = Buffer.concat([Buffer.from([0xff, 0xfe]), comLen, comBytes]);
  const eoi = Buffer.from([0xff, 0xd9]);
  return Buffer.concat([soi, comMarker, eoi]);
}

function createHealthyNtfsGptImage(filePath: string): void {
  const totalSectors = 16384; // 8 MiB
  const img = Buffer.alloc(totalSectors * 512);
  const partStartLba = 2048;
  const partSectors = 14000;

  writeProtectiveMbrAndGpt(img, totalSectors, [
    {
      name: 'Datos_Trabajo_NTFS',
      typeGuid: 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7',
      firstLba: partStartLba,
      lastLba: partStartLba + partSectors - 1,
    },
  ]);

  // NTFS $Boot at partStartLba
  const bootOff = partStartLba * 512;
  img.write('NTFS    ', bootOff + 3, 'ascii');
  img.writeUInt16LE(512, bootOff + 11); // bytesPerSector
  img[bootOff + 13] = 8; // sectorsPerCluster -> 4096B clusters
  img.writeBigUInt64LE(BigInt(partSectors - 1), bootOff + 40);
  img.writeBigUInt64LE(4n, bootOff + 48); // $MFT at LCN 4
  img.writeInt8(-10, bootOff + 64); // MFT record = 2^10 = 1024B
  img.writeUInt16LE(0xaa55, bootOff + 510);

  const bytesPerCluster = 4096;
  const mftBaseOff = bootOff + 4 * bytesPerCluster;

  // Write non-resident payloads at LCN 20 and LCN 22
  const deletedReportPayload = Buffer.from(
    'INFORME FORENSE CONFIDENCIAL - RECUPERADO DE CLUSTER NO RESIDENTE\n' +
      'Proyecto: Auditoría Q4 2026\n' +
      'Estado: Este archivo fue eliminado de la tabla $MFT pero sus clústeres de datos permanecieron intactos.\n'.repeat(12),
    'utf8',
  );
  deletedReportPayload.copy(img, bootOff + 20 * bytesPerCluster);

  const activeCsvPayload = Buffer.from(
    'fecha,concepto,importe_eur\n2026-10-01,Licencia Laboratorio,1450.00\n2026-10-15,Discos Destino SATA,320.00\n',
    'utf8',
  );
  activeCsvPayload.copy(img, bootOff + 22 * bytesPerCluster);

  // Unallocated orphaned artifacts for Level 4 Carving
  buildSyntheticPng('Captura_Sin_MFT_NTFS').copy(img, bootOff + 40 * bytesPerCluster);
  buildSyntheticPdf('Factura_Huerfana_2026').copy(img, bootOff + 44 * bytesPerCluster);

  const records: Array<[number, Buffer]> = [
    [
      0,
      buildMftRecord(0, {
        inUse: true,
        isDirectory: false,
        parentRecordNum: 5,
        name: '$MFT',
        nonResidentRun: {lcn: 4, clusterCount: 8, fileSize: 32 * 1024},
      }),
    ],
    [5, buildMftRecord(5, {inUse: true, isDirectory: true, parentRecordNum: 5, name: '.'})],
    [20, buildMftRecord(20, {inUse: true, isDirectory: true, parentRecordNum: 5, name: 'Documentos'})],
    [21, buildMftRecord(21, {inUse: true, isDirectory: true, parentRecordNum: 5, name: 'Proyectos'})],
    [
      22,
      buildMftRecord(22, {
        inUse: true,
        isDirectory: false,
        parentRecordNum: 20,
        name: 'contrato_2026.txt',
        residentContent: Buffer.from('Contrato de servicios técnicos 2026 — Archivo activo residente en $MFT.\n', 'utf8'),
      }),
    ],
    [
      23,
      buildMftRecord(23, {
        inUse: true,
        isDirectory: false,
        parentRecordNum: 20,
        name: 'presupuesto_2026.csv',
        nonResidentRun: {lcn: 22, clusterCount: 1, fileSize: activeCsvPayload.length},
      }),
    ],
    [
      24,
      buildMftRecord(24, {
        inUse: false, // DELETED resident file!
        isDirectory: false,
        parentRecordNum: 21,
        name: 'clave_respaldo_borrada.txt',
        residentContent: Buffer.from('RESPALDO_LOCAL_RECUPERABLE: Token-LAB-2026-9941\n', 'utf8'),
      }),
    ],
    [
      25,
      buildMftRecord(25, {
        inUse: false, // DELETED non-resident file!
        isDirectory: false,
        parentRecordNum: 21,
        name: 'informe_confidencial_eliminado.txt',
        nonResidentRun: {lcn: 20, clusterCount: 1, fileSize: deletedReportPayload.length},
      }),
    ],
  ];

  for (const [idx, recBuf] of records) {
    recBuf.copy(img, mftBaseOff + idx * 1024);
  }

  fs.writeFileSync(filePath, img);
}

function writeFat32DirEntry(
  buf: Buffer,
  offset: number,
  options: {
    shortName11: string;
    lfnName?: string;
    isDeleted: boolean;
    isDirectory: boolean;
    startCluster: number;
    fileSize: number;
  },
): number {
  let cursor = offset;
  if (options.lfnName) {
    const lfn = options.lfnName;
    const chunks = Math.ceil(lfn.length / 13);
    for (let seq = chunks; seq >= 1; seq--) {
      const lfnBuf = Buffer.alloc(32, 0xff);
      lfnBuf[0] = options.isDeleted ? 0xe5 : seq === chunks ? seq | 0x40 : seq;
      lfnBuf[11] = 0x0f;
      lfnBuf[12] = 0x00;
      lfnBuf[13] = 0x00;
      lfnBuf.writeUInt16LE(0, 26);

      const startIdx = (seq - 1) * 13;
      const charOffsets = [1, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
      for (let c = 0; c < 13; c++) {
        const chIdx = startIdx + c;
        const code = chIdx < lfn.length ? lfn.charCodeAt(chIdx) : chIdx === lfn.length ? 0x0000 : 0xffff;
        lfnBuf.writeUInt16LE(code, charOffsets[c]);
      }
      lfnBuf.copy(buf, cursor);
      cursor += 32;
    }
  }

  const ent = Buffer.alloc(32);
  ent.write(options.shortName11.padEnd(11, ' ').slice(0, 11), 0, 'ascii');
  if (options.isDeleted) ent[0] = 0xe5;
  ent[11] = options.isDirectory ? 0x10 : 0x20;
  // DOS date 2026-11-20 => ((2026-1980)<<9)|(11<<5)|20 = (46<<9)|(11<<5)|20 = 23924
  ent.writeUInt16LE(23924, 16);
  ent.writeUInt16LE(23924, 24);
  ent.writeUInt16LE((options.startCluster >>> 16) & 0xffff, 20);
  ent.writeUInt16LE(options.startCluster & 0xffff, 26);
  ent.writeUInt32LE(options.fileSize, 28);
  ent.copy(buf, cursor);
  return cursor + 32;
}

function createUsbFat32Image(filePath: string): void {
  const totalSectors = 16384; // 8 MiB
  const img = Buffer.alloc(totalSectors * 512);
  const partStart = 2048;
  const partSectors = 14000;

  // MBR
  img[446 + 4] = 0x0c; // FAT32 LBA
  img.writeUInt32LE(partStart, 446 + 8);
  img.writeUInt32LE(partSectors, 446 + 12);
  img.writeUInt16LE(0xaa55, 510);

  const vbrOff = partStart * 512;
  img.writeUInt16LE(512, vbrOff + 11);
  img[vbrOff + 13] = 8; // 4096B clusters
  img.writeUInt16LE(32, vbrOff + 14); // reserved sectors
  img[vbrOff + 16] = 2; // 2 FATs
  img.writeUInt32LE(64, vbrOff + 36); // sectors per FAT
  img.writeUInt32LE(2, vbrOff + 44); // root cluster 2
  img.write('USB_RESPALDO', vbrOff + 71, 'ascii');
  img.write('FAT32   ', vbrOff + 82, 'ascii');
  img.writeUInt16LE(0xaa55, vbrOff + 510);

  const fatOff = vbrOff + 32 * 512;
  const dataOff = vbrOff + (32 + 2 * 64) * 512;
  const clusterOff = (c: number) => dataOff + (c - 2) * 4096;

  // FAT entries: 2=root EOC, 3=subdir EOC, 4=active file EOC, 5=deleted (0 in FAT), 6=deleted (0 in FAT)
  img.writeUInt32LE(0x0ffffff8, fatOff + 0);
  img.writeUInt32LE(0x0fffffff, fatOff + 4);
  img.writeUInt32LE(0x0fffffff, fatOff + 8); // cluster 2 (root)
  img.writeUInt32LE(0x0fffffff, fatOff + 12); // cluster 3 (Fotos subdir)
  img.writeUInt32LE(0x0fffffff, fatOff + 16); // cluster 4 (active readme)

  const rootDir = img.subarray(clusterOff(2), clusterOff(2) + 4096);
  let cur = 0;
  cur = writeFat32DirEntry(rootDir, cur, {
    shortName11: 'FOTOS      ',
    lfnName: 'Fotos_Vacaciones',
    isDeleted: false,
    isDirectory: true,
    startCluster: 3,
    fileSize: 0,
  });
  const readmeBuf = Buffer.from('Índice USB FAT32 — Archivo activo intacto.\n', 'utf8');
  readmeBuf.copy(img, clusterOff(4));
  cur = writeFat32DirEntry(rootDir, cur, {
    shortName11: 'LEEME   TXT',
    lfnName: 'leeme_usb.txt',
    isDeleted: false,
    isDirectory: false,
    startCluster: 4,
    fileSize: readmeBuf.length,
  });

  const deletedNotes = Buffer.from(
    'NOTAS PERSONALES BORRADAS (FAT32 0xE5)\nRecuperadas desde clúster 5 aunque la entrada fue marcada como eliminada.\n',
    'utf8',
  );
  deletedNotes.copy(img, clusterOff(5));
  writeFat32DirEntry(rootDir, cur, {
    shortName11: 'NOTAS   MD ',
    lfnName: 'notas_borradas.md',
    isDeleted: true,
    isDirectory: false,
    startCluster: 5,
    fileSize: deletedNotes.length,
  });

  // Subdir cluster 3
  const subDir = img.subarray(clusterOff(3), clusterOff(3) + 4096);
  const deletedPhotoIdx = Buffer.from('IMG_2026_001.JPG -> Sector 3044\nIMG_2026_002.JPG -> Sector 3120\n', 'utf8');
  deletedPhotoIdx.copy(img, clusterOff(6));
  writeFat32DirEntry(subDir, 0, {
    shortName11: 'INDICE  TXT',
    lfnName: 'fotos_viaje_indice.txt',
    isDeleted: true,
    isDirectory: false,
    startCluster: 6,
    fileSize: deletedPhotoIdx.length,
  });

  // Unallocated clusters containing orphaned JPEG & PNG signatures for Level 4 Carving
  buildSyntheticJpeg('Camara_USB_Vacaciones_2026').copy(img, clusterOff(10));
  buildSyntheticPng('Miniatura_Carving_FAT32').copy(img, clusterOff(12));

  fs.writeFileSync(filePath, img);
}

function writeExfatEntrySet(
  buf: Buffer,
  offset: number,
  options: {
    name: string;
    isDeleted: boolean;
    isDirectory: boolean;
    firstCluster: number;
    dataLength: number;
    noFatChain: boolean;
  },
): number {
  const nameLen = options.name.length;
  const nameSlots = Math.ceil(nameLen / 15);
  const secondaryCount = 1 + nameSlots;

  // Primary File Entry (0x85 active / 0x05 deleted)
  const fileEnt = Buffer.alloc(32);
  fileEnt[0] = options.isDeleted ? 0x05 : 0x85;
  fileEnt[1] = secondaryCount;
  fileEnt.writeUInt16LE(options.isDirectory ? 0x10 : 0x20, 4);
  fileEnt.writeUInt16LE(23924, 10);
  fileEnt.writeUInt16LE(23924, 14);
  fileEnt.copy(buf, offset);

  // Stream Extension (0xC0 active / 0x40 deleted)
  const streamEnt = Buffer.alloc(32);
  streamEnt[0] = options.isDeleted ? 0x40 : 0xc0;
  streamEnt[1] = 0x01 | (options.noFatChain ? 0x02 : 0x00);
  streamEnt[3] = nameLen;
  streamEnt.writeUInt32LE(options.firstCluster, 20);
  streamEnt.writeBigUInt64LE(BigInt(options.dataLength), 24);
  streamEnt.copy(buf, offset + 32);

  // File Name entries (0xC1 active / 0x41 deleted)
  for (let s = 0; s < nameSlots; s++) {
    const nameEnt = Buffer.alloc(32);
    nameEnt[0] = options.isDeleted ? 0x41 : 0xc1;
    const slice = options.name.slice(s * 15, (s + 1) * 15);
    Buffer.from(slice, 'utf16le').copy(nameEnt, 2);
    nameEnt.copy(buf, offset + (2 + s) * 32);
  }

  return offset + (1 + secondaryCount) * 32;
}

function createExfatCorruptTestImage(filePath: string): void {
  const totalSectors = 16384;
  const img = Buffer.alloc(totalSectors * 512);
  const partStart = 2048;
  const partSectors = 14000;

  img[446 + 4] = 0x07;
  img.writeUInt32LE(partStart, 446 + 8);
  img.writeUInt32LE(partSectors, 446 + 12);
  img.writeUInt16LE(0xaa55, 510);

  const vbrOff = partStart * 512;
  img.write('EXFAT   ', vbrOff + 3, 'ascii');
  img.writeUInt32LE(24, vbrOff + 80); // fatOffsetSectors
  img.writeUInt32LE(32, vbrOff + 84); // fatLengthSectors
  img.writeUInt32LE(64, vbrOff + 88); // clusterHeapOffsetSectors
  img.writeUInt32LE(1500, vbrOff + 92); // clusterCount
  img.writeUInt32LE(2, vbrOff + 96); // rootDirCluster
  img[vbrOff + 108] = 9; // 512B sector
  img[vbrOff + 109] = 3; // 8 sectors/cluster -> 4096B
  img.writeUInt16LE(0xaa55, vbrOff + 510);

  const fatOff = vbrOff + 24 * 512;
  const heapOff = vbrOff + 64 * 512;
  const clusterOff = (c: number) => heapOff + (c - 2) * 4096;

  // Root cluster 2 -> EOC
  img.writeUInt32LE(0xffffffff, fatOff + 8);
  // Intentional FAT cycle for cluster 8 -> 9 -> 8 (corrupted structure test!)
  img.writeUInt32LE(9, fatOff + 8 * 4);
  img.writeUInt32LE(8, fatOff + 9 * 4);

  const rootBuf = img.subarray(clusterOff(2), clusterOff(2) + 4096);
  let cur = 0;

  const activeExfat = Buffer.from('Archivo activo exFAT SDXC — Grabación de campo OK.\n', 'utf8');
  activeExfat.copy(img, clusterOff(4));
  cur = writeExfatEntrySet(rootBuf, cur, {
    name: 'bitacora_sd.txt',
    isDeleted: false,
    isDirectory: false,
    firstCluster: 4,
    dataLength: activeExfat.length,
    noFatChain: true,
  });

  const deletedExfat = Buffer.from('CLIP_0042_RECUPERABLE: Metadatos de cámara SD borrados.\n', 'utf8');
  deletedExfat.copy(img, clusterOff(5));
  cur = writeExfatEntrySet(rootBuf, cur, {
    name: 'clip_0042_borrado.log',
    isDeleted: true,
    isDirectory: false,
    firstCluster: 5,
    dataLength: deletedExfat.length,
    noFatChain: true,
  });

  // File pointing to the intentional FAT cycle (cluster 8 <-> 9)
  cur = writeExfatEntrySet(rootBuf, cur, {
    name: 'cadena_ciclica_corrupta.bin',
    isDeleted: false,
    isDirectory: false,
    firstCluster: 8,
    dataLength: 8192,
    noFatChain: false,
  });

  // Intentionally truncated 0x85 entry claiming 20 secondary entries near end of cluster
  rootBuf[cur] = 0x85;
  rootBuf[cur + 1] = 200;

  fs.writeFileSync(filePath, img);
}

function createBitlockerSsdImage(filePath: string): void {
  const totalSectors = 16384;
  const img = Buffer.alloc(totalSectors * 512);
  writeProtectiveMbrAndGpt(img, totalSectors, [
    {
      name: 'Sistema_NVMe_Cifrado',
      typeGuid: 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7',
      firstLba: 2048,
      lastLba: 16000,
    },
  ]);

  const vbrOff = 2048 * 512;
  img.write('-FVE-FS-', vbrOff + 3, 'ascii');
  img.writeUInt16LE(512, vbrOff + 11);
  img.writeUInt16LE(0xaa55, vbrOff + 510);

  fs.writeFileSync(filePath, img);
}

function createFailingHddImage(filePath: string): void {
  createUsbFat32Image(filePath);
}

function createDegradedPendingHddImage(filePath: string): void {
  const totalSectors = 16384; // 8 MiB
  const img = Buffer.alloc(totalSectors * 512);
  const partStartLba = 2048;
  const partSectors = 14000;

  writeProtectiveMbrAndGpt(img, totalSectors, [
    {
      name: 'Volumen_Degradado_NTFS',
      typeGuid: 'EBD0A0A2-B9E5-4433-87C0-68B6B72699C7',
      firstLba: partStartLba,
      lastLba: partStartLba + partSectors - 1,
    },
  ]);

  const bootOff = partStartLba * 512;
  img.write('NTFS    ', bootOff + 3, 'ascii');
  img.writeUInt16LE(512, bootOff + 11);
  img[bootOff + 13] = 8;
  img.writeBigUInt64LE(BigInt(partSectors - 1), bootOff + 40);
  img.writeBigUInt64LE(4n, bootOff + 48);
  img.writeInt8(-10, bootOff + 64);
  img.writeUInt16LE(0xaa55, bootOff + 510);

  const bytesPerCluster = 4096;
  const mftBaseOff = bootOff + 4 * bytesPerCluster;

  const activeData = Buffer.from(
    'REGISTRO CONTABLE ACTIVO 2026 — Ocupa el clúster 22 previamente liberado.\n'.repeat(4),
    'utf8',
  );
  activeData.copy(img, bootOff + 22 * bytesPerCluster);

  const intactDeletedData = Buffer.from(
    'RESPALDO INTACTO ANTES DE IMAGEN: Clúster 24 libre y aún no sobrescrito.\n',
    'utf8',
  );
  intactDeletedData.copy(img, bootOff + 24 * bytesPerCluster);

  // Embedded artifacts for Level 3 -> Level 4 workflow:
  // LBA 2306 lies inside the transient slow zone [2304..2319] skipped by Level 2 and rescued by Level 3!
  buildSyntheticPdf('Evidencia_Rescatada_Nivel3_LBA2306').copy(img, 2306 * 512);
  buildSyntheticPng('Diagrama_Auditoria_Nivel4').copy(img, bootOff + 42 * bytesPerCluster);
  buildSyntheticJpeg('Evidencia_Fotografica_Nivel4').copy(img, bootOff + 46 * bytesPerCluster);

  const records: Array<[number, Buffer]> = [
    [
      0,
      buildMftRecord(0, {
        inUse: true,
        isDirectory: false,
        parentRecordNum: 5,
        name: '$MFT',
        nonResidentRun: {lcn: 4, clusterCount: 8, fileSize: 32 * 1024},
      }),
    ],
    [5, buildMftRecord(5, {inUse: true, isDirectory: true, parentRecordNum: 5, name: '.'})],
    [20, buildMftRecord(20, {inUse: true, isDirectory: true, parentRecordNum: 5, name: 'Auditoria'})],
    [
      21,
      buildMftRecord(21, {
        inUse: true,
        isDirectory: false,
        parentRecordNum: 20,
        name: 'contabilidad_actual.csv',
        nonResidentRun: {lcn: 22, clusterCount: 1, fileSize: activeData.length},
      }),
    ],
    [
      22,
      buildMftRecord(22, {
        inUse: false, // DELETED and OVERWRITTEN on LCN 22!
        isDirectory: false,
        parentRecordNum: 20,
        name: 'borrador_sobrescrito.txt',
        nonResidentRun: {lcn: 22, clusterCount: 1, fileSize: 240},
      }),
    ],
    [
      23,
      buildMftRecord(23, {
        inUse: false, // DELETED and still intact on LCN 24
        isDirectory: false,
        parentRecordNum: 20,
        name: 'borrador_intacto.txt',
        nonResidentRun: {lcn: 24, clusterCount: 1, fileSize: intactDeletedData.length},
      }),
    ],
  ];

  for (const [idx, recBuf] of records) {
    recBuf.copy(img, mftBaseOff + idx * 1024);
  }
  fs.writeFileSync(filePath, img);
}

export interface LabSampleSpec {
  deviceId: string;
  filename: string;
  profile: DeviceHardwareProfile;
  builder: (filePath: string) => void;
}

export const LAB_SAMPLES: LabSampleSpec[] = [
  {
    deviceId: 'lab-ntfs-gpt-01',
    filename: 'lab_01_healthy_ntfs_gpt.img',
    builder: createHealthyNtfsGptImage,
    profile: {
      model: 'WDC WD2003FZEX-00SRLA0 (Imagen GPT/NTFS)',
      serialNumber: 'WD-WMC6N0F91021',
      interfaceType: 'SATA_HDD',
      description: 'Disco HDD saludable con tabla GPT y volumen NTFS con archivos activos y eliminados en $MFT.',
      smart: {
        smartSupported: true,
        temperatureC: 34,
        powerOnHours: 4120,
        reallocatedSectors: 0,
        pendingSectors: 0,
        uncorrectableSectors: 0,
        readLatencyMsP95: 14,
        ioTimeoutsObserved: 0,
        trimEnabledLikely: false,
        mechanicalSymptoms: false,
        attributes: [
          {id: 5, name: 'Reallocated_Sector_Ct', rawValue: 0, normalized: 200, threshold: 140, status: 'NOMINAL'},
          {id: 194, name: 'Temperature_Celsius', rawValue: 34, normalized: 116, threshold: 0, status: 'NOMINAL', unit: '°C'},
          {id: 197, name: 'Current_Pending_Sector', rawValue: 0, normalized: 200, threshold: 0, status: 'NOMINAL'},
          {id: 198, name: 'Offline_Uncorrectable', rawValue: 0, normalized: 200, threshold: 0, status: 'NOMINAL'},
        ],
      },
    },
  },
  {
    deviceId: 'lab-fat32-usb-02',
    filename: 'lab_02_usb_fat32_deleted.img',
    builder: createUsbFat32Image,
    profile: {
      model: 'SanDisk Ultra USB 3.0 (Imagen MBR/FAT32)',
      serialNumber: '4C53000124081911',
      interfaceType: 'USB_FLASH',
      description: 'Pendrive USB con tabla MBR, partición FAT32, nombres largos LFN y entradas borradas 0xE5 recuperables.',
      smart: {
        smartSupported: false,
        temperatureC: null,
        powerOnHours: null,
        reallocatedSectors: 0,
        pendingSectors: 0,
        uncorrectableSectors: 0,
        readLatencyMsP95: 22,
        ioTimeoutsObserved: 0,
        trimEnabledLikely: false,
        mechanicalSymptoms: false,
        attributes: [],
      },
    },
  },
  {
    deviceId: 'lab-exfat-corrupt-03',
    filename: 'lab_03_sd_exfat_corrupt.img',
    builder: createExfatCorruptTestImage,
    profile: {
      model: 'Lexar Professional SDXC UHS-II (exFAT + Daño)',
      serialNumber: 'SDXC-99402811',
      interfaceType: 'SD_CARD',
      description: 'Tarjeta SDXC exFAT con archivos borrados 0x05 y estructuras corruptas intencionales (ciclo FAT y entrada truncada).',
      smart: {
        smartSupported: false,
        temperatureC: null,
        powerOnHours: null,
        reallocatedSectors: 0,
        pendingSectors: 0,
        uncorrectableSectors: 0,
        readLatencyMsP95: 48,
        ioTimeoutsObserved: 0,
        trimEnabledLikely: true,
        mechanicalSymptoms: false,
        attributes: [],
      },
    },
  },
  {
    deviceId: 'lab-nvme-bitlocker-04',
    filename: 'lab_04_nvme_bitlocker_ssd.img',
    builder: createBitlockerSsdImage,
    profile: {
      model: 'Samsung SSD 980 PRO 1TB NVMe (BitLocker)',
      serialNumber: 'S5GXNF0R819204',
      interfaceType: 'NVME',
      description: 'Unidad NVMe con volumen cifrado BitLocker (-FVE-FS-) y advertencias reales de TRIM.',
      smart: {
        smartSupported: true,
        temperatureC: 41,
        powerOnHours: 1980,
        reallocatedSectors: 0,
        pendingSectors: 0,
        uncorrectableSectors: 0,
        readLatencyMsP95: 3,
        ioTimeoutsObserved: 0,
        trimEnabledLikely: true,
        mechanicalSymptoms: false,
        attributes: [
          {id: 5, name: 'Media_Wearout_Indicator', rawValue: 96, normalized: 96, threshold: 10, status: 'NOMINAL', unit: '%'},
          {id: 194, name: 'Composite_Temperature', rawValue: 41, normalized: 59, threshold: 0, status: 'NOMINAL', unit: '°C'},
        ],
      },
    },
  },
  {
    deviceId: 'lab-failing-hdd-05',
    filename: 'lab_05_failing_hdd_mechanical.img',
    builder: createFailingHddImage,
    profile: {
      model: 'Seagate Barracuda ST2000DM008 (Deterioro Crítico)',
      serialNumber: 'ZFL1902K-FAIL',
      interfaceType: 'SATA_HDD',
      description: 'Disco HDD con sectores pendientes, reasignaciones, timeouts de lectura y síntomas mecánicos (activa recomendación de parada).',
      smart: {
        smartSupported: true,
        temperatureC: 52,
        powerOnHours: 29450,
        reallocatedSectors: 412,
        pendingSectors: 64,
        uncorrectableSectors: 18,
        readLatencyMsP95: 640,
        ioTimeoutsObserved: 4,
        trimEnabledLikely: false,
        mechanicalSymptoms: true,
        attributes: [
          {id: 5, name: 'Reallocated_Sector_Ct', rawValue: 412, normalized: 38, threshold: 10, status: 'CRITICO'},
          {id: 194, name: 'Temperature_Celsius', rawValue: 52, normalized: 48, threshold: 0, status: 'PRECAUCION', unit: '°C'},
          {id: 197, name: 'Current_Pending_Sector', rawValue: 64, normalized: 72, threshold: 0, status: 'CRITICO'},
          {id: 198, name: 'Offline_Uncorrectable', rawValue: 18, normalized: 80, threshold: 0, status: 'CRITICO'},
        ],
      },
    },
  },
  {
    deviceId: 'lab-degraded-hdd-06',
    filename: 'lab_06_degraded_hdd_pending.img',
    builder: createDegradedPendingHddImage,
    profile: {
      model: 'Toshiba DT01ACA100 (Sectores Pendientes · Nivel 3)',
      serialNumber: 'TOS-9940-DEG',
      interfaceType: 'SATA_HDD',
      description: 'Disco HDD con sectores pendientes/reasignados sin daño mecánico (recomienda imagen Nivel 3 y muestra colisión de clústeres NTFS).',
      simulatedBadSectors: [
        {
          startLba: 2100,
          count: 8,
          recoverableOnRetry: true,
          reason: 'Timeout transitorio en pasada rápida (recuperable en Nivel 3)',
        },
        {
          startLba: 2304,
          count: 16,
          recoverableOnRetry: true,
          reason: 'Zona térmica inestable que contiene artefacto PDF rescatable mediante split + lectura inversa',
        },
        {
          startLba: 2500,
          count: 2,
          recoverableOnRetry: false,
          reason: 'Error ECC no corregible permanente en superficie de plato',
        },
      ],
      smart: {
        smartSupported: true,
        temperatureC: 45,
        powerOnHours: 16200,
        reallocatedSectors: 22,
        pendingSectors: 14,
        uncorrectableSectors: 2,
        readLatencyMsP95: 235,
        ioTimeoutsObserved: 2,
        trimEnabledLikely: false,
        mechanicalSymptoms: false,
        attributes: [
          {id: 5, name: 'Reallocated_Sector_Ct', rawValue: 22, normalized: 92, threshold: 10, status: 'PRECAUCION'},
          {id: 194, name: 'Temperature_Celsius', rawValue: 45, normalized: 55, threshold: 0, status: 'NOMINAL', unit: '°C'},
          {id: 197, name: 'Current_Pending_Sector', rawValue: 14, normalized: 90, threshold: 0, status: 'CRITICO'},
          {id: 198, name: 'Offline_Uncorrectable', rawValue: 2, normalized: 98, threshold: 0, status: 'PRECAUCION'},
        ],
      },
    },
  },
];

const SAMPLE_IMAGE_VERSION = 2;

export function listExistingLabSampleImages(samplesDir: string): DiskDevice[] {
  if (!fs.existsSync(samplesDir)) return [];
  const devices: DiskDevice[] = [];
  for (const spec of LAB_SAMPLES) {
    const imgPath = path.join(samplesDir, spec.filename);
    if (!fs.existsSync(imgPath)) continue;
    const stat = fs.statSync(imgPath);
    if (!stat.isFile()) continue;
    devices.push({
      deviceId: spec.deviceId,
      displayName: spec.profile.model,
      model: spec.profile.model,
      serialNumber: spec.profile.serialNumber,
      interfaceType: spec.profile.interfaceType,
      capacityBytes: stat.size,
      sectorSize: 512,
      totalSectors: Math.floor(stat.size / 512),
      sourcePath: imgPath,
      isSampleLabImage: true,
      isReadOnlyVerified: true,
      description: spec.profile.description,
    });
  }
  return devices;
}

export function ensureLabSampleImages(samplesDir: string): DiskDevice[] {
  fs.mkdirSync(samplesDir, {recursive: true});
  const devices: DiskDevice[] = [];

  for (const spec of LAB_SAMPLES) {
    const imgPath = path.join(samplesDir, spec.filename);
    const metaPath = path.join(samplesDir, `${spec.filename}.meta.json`);
    let metaVersion = 0;
    if (fs.existsSync(metaPath)) {
      try {
        const parsed = JSON.parse(fs.readFileSync(metaPath, 'utf8')) as {imageVersion?: number};
        metaVersion = parsed.imageVersion ?? 0;
      } catch {
        metaVersion = 0;
      }
    }
    if (!fs.existsSync(imgPath) || metaVersion !== SAMPLE_IMAGE_VERSION) {
      spec.builder(imgPath);
    }
    fs.writeFileSync(
      metaPath,
      JSON.stringify({...spec.profile, imageVersion: SAMPLE_IMAGE_VERSION}, null, 2),
      'utf8',
    );
    const stat = fs.statSync(imgPath);
    devices.push({
      deviceId: spec.deviceId,
      displayName: spec.profile.model,
      model: spec.profile.model,
      serialNumber: spec.profile.serialNumber,
      interfaceType: spec.profile.interfaceType,
      capacityBytes: stat.size,
      sectorSize: 512,
      totalSectors: Math.floor(stat.size / 512),
      sourcePath: imgPath,
      isSampleLabImage: true,
      isReadOnlyVerified: true,
      description: spec.profile.description,
    });
  }

  return devices;
}
