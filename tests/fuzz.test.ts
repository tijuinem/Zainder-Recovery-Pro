import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {test} from 'node:test';
import {parseExfatPartition, parseFat32Partition} from '../server/engine/parsers/fat32ExfatParser.ts';
import {parseNtfsPartition} from '../server/engine/parsers/ntfsParser.ts';
import {parsePartitions} from '../server/engine/parsers/partitionParser.ts';
import {ReadOnlyBlockDevice} from '../server/engine/readOnlyDevice.ts';
import type {PartitionInfo} from '../shared/contract.ts';

function createRng(seed: number): () => number {
  let s = seed >>> 0;
  return () => {
    s = (s * 1664525 + 1013904223) >>> 0;
    return s;
  };
}

test('Fuzzing: 200 deterministic corrupted binary images never panic, overflow, or hang parsers', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-fuzz-suite-'));
  const rng = createRng(20261123);

  try {
    for (let i = 0; i < 200; i++) {
      const imgPath = path.join(tmpDir, `fuzz_${i}.img`);
      const sizeSectors = 64 + (rng() % 256);
      const buf = Buffer.alloc(sizeSectors * 512);

      // Fill with structured headers + deterministic random mutations
      for (let b = 0; b < buf.length; b += 4) {
        buf.writeUInt32LE(rng(), b);
      }

      // Inject partial valid signatures on alternating cases to force deep parser branches
      const mode = i % 5;
      if (mode === 0) {
        buf.writeUInt16LE(0xaa55, 510);
      } else if (mode === 1) {
        buf.writeUInt16LE(0xaa55, 510);
        buf[446 + 4] = 0xee;
        buf.write('EFI PART', 512, 'ascii');
      } else if (mode === 2) {
        buf.write('NTFS    ', 3, 'ascii');
        buf.writeUInt16LE(512, 11);
        buf[13] = 8;
        buf.write('FILE', 512 * 4, 'ascii');
      } else if (mode === 3) {
        buf.writeUInt16LE(512, 11);
        buf[13] = 8;
        buf.write('FAT32   ', 82, 'ascii');
      } else {
        buf.write('EXFAT   ', 3, 'ascii');
        buf[108] = 9;
        buf[109] = 3;
      }

      fs.writeFileSync(imgPath, buf);
      const dev = ReadOnlyBlockDevice.open(imgPath, {
        sessionId: `fuzz-${i}`,
        targetLabel: `fuzz_${i}.img`,
      });

      try {
        const partRes = parsePartitions(dev);
        assert.ok(Array.isArray(partRes.partitions));

        const syntheticPart: PartitionInfo = {
          partitionIndex: 0,
          scheme: 'MBR',
          startLba: 0,
          sectorCount: sizeSectors,
          sizeBytes: buf.length,
          typeCode: '0x07',
          typeDescription: 'Fuzz',
          filesystemType: 'NTFS',
          volumeLabel: 'Fuzz',
          isBootable: false,
          isEncrypted: false,
          parseWarnings: [],
        };

        const ntfsRes = parseNtfsPartition(dev, syntheticPart, false);
        const fatRes = parseFat32Partition(dev, syntheticPart, false);
        const exfatRes = parseExfatPartition(dev, syntheticPart, false);

        assert.ok(Array.isArray(ntfsRes.files));
        assert.ok(Array.isArray(fatRes.files));
        assert.ok(Array.isArray(exfatRes.files));
      } finally {
        dev.close();
      }
    }
  } finally {
    fs.rmSync(tmpDir, {recursive: true, force: true});
  }
});
