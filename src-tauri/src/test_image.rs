//! Puerto de server/engine/testImageGenerator.ts — generador determinista de
//! imágenes sintéticas LAB (MBR/GPT + NTFS / FAT32 / exFAT / BitLocker), byte a byte.

use serde_json::{json, Value};

use crate::contract::{DeviceInterfaceType, DiskDevice, RiskLevel, SmartAttribute, SmartTelemetry};
use crate::triage::{DeviceHardwareProfile, SimulatedBadZone};

// ---------------------------------------------------------------------------
// helpers binarios
// ---------------------------------------------------------------------------

fn crc32(buf: &[u8]) -> u32 {
    let mut crc: u32 = 0xffff_ffff;
    for &b in buf {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ ((crc & 1) * 0xedb8_8320);
        }
    }
    crc ^ 0xffff_ffff
}

fn hex_decode(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for pair in b.chunks_exact(2) {
        let hi_val = (pair[0] as char).to_digit(16);
        let lo_val = (pair[1] as char).to_digit(16);
        if let (Some(h), Some(l)) = (hi_val, lo_val) {
            out.push(((h << 4) | l) as u8);
        }
    }
    out
}

fn encode_guid_le(guid_str: &str) -> [u8; 16] {
    let parts: Vec<&str> = guid_str.split('-').collect();
    let mut buf = [0u8; 16];
    if parts.len() < 5 {
        return buf;
    }
    let p0 = u32::from_str_radix(parts[0], 16).unwrap_or(0);
    buf[0..4].copy_from_slice(&p0.to_le_bytes());
    let p1 = u16::from_str_radix(parts[1], 16).unwrap_or(0);
    buf[4..6].copy_from_slice(&p1.to_le_bytes());
    let p2 = u16::from_str_radix(parts[2], 16).unwrap_or(0);
    buf[6..8].copy_from_slice(&p2.to_le_bytes());
    let b3 = hex_decode(parts[3]);
    for (i, b) in b3.iter().take(6).enumerate() {
        buf[8 + i] = *b;
    }
    let b4 = hex_decode(parts[4]);
    for (i, b) in b4.iter().take(6).enumerate() {
        buf[10 + i] = *b;
    }
    buf
}

fn poke_u8(img: &mut [u8], off: usize, v: u8) {
    if off < img.len() {
        img[off] = v;
    }
}

fn poke_u16le(img: &mut [u8], off: usize, v: u16) {
    if off + 2 <= img.len() {
        img[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }
}

fn poke_u32le(img: &mut [u8], off: usize, v: u32) {
    if off + 4 <= img.len() {
        img[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
}

fn poke_u64le(img: &mut [u8], off: usize, v: u64) {
    if off + 8 <= img.len() {
        img[off..off + 8].copy_from_slice(&v.to_le_bytes());
    }
}

fn poke_i8(img: &mut [u8], off: usize, v: i8) {
    if off < img.len() {
        img[off] = v as u8;
    }
}

fn write_ascii(img: &mut [u8], off: usize, s: &str) {
    for (i, b) in s.bytes().enumerate() {
        poke_u8(img, off + i, b);
    }
}

fn utf16le_bytes(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

fn copy_into(dst: &mut [u8], src: &[u8], at: usize) {
    let n = src.len().min(dst.len().saturating_sub(at));
    dst[at..at + n].copy_from_slice(&src[..n]);
}

// ---------------------------------------------------------------------------
// writeProtectiveMbrAndGpt
// ---------------------------------------------------------------------------

struct GptPartition {
    name: &'static str,
    type_guid: &'static str,
    first_lba: u64,
    last_lba: u64,
}

fn write_protective_mbr_and_gpt(img: &mut [u8], total_sectors: u64, partitions: &[GptPartition]) {
    // LBA 0: Protective MBR
    poke_u8(img, 446 + 4, 0xee);
    poke_u32le(img, 446 + 8, 1);
    poke_u32le(img, 446 + 12, (total_sectors - 1).min(0xffff_ffff) as u32);
    poke_u16le(img, 510, 0xaa55);

    // LBA 2..33: entradas de partición (128 * 128 bytes = 32 sectores)
    let mut entry_table = vec![0u8; 128 * 128];
    for (idx, p) in partitions.iter().enumerate() {
        let off = idx * 128;
        copy_into(&mut entry_table, &encode_guid_le(p.type_guid), off);
        copy_into(
            &mut entry_table,
            &encode_guid_le(&format!("11111111-2222-3333-4444-55555555550{idx}")),
            off + 16,
        );
        poke_u64le(&mut entry_table, off + 32, p.first_lba);
        poke_u64le(&mut entry_table, off + 40, p.last_lba);
        let name_buf = utf16le_bytes(p.name);
        let n = name_buf.len().min(72);
        copy_into(&mut entry_table, &name_buf[..n], off + 56);
    }
    copy_into(img, &entry_table, 2 * 512);

    // LBA 1: GPT Header
    let mut header = [0u8; 512];
    write_ascii(&mut header, 0, "EFI PART");
    poke_u32le(&mut header, 8, 0x0001_0000);
    poke_u32le(&mut header, 12, 92);
    poke_u64le(&mut header, 24, 1);
    poke_u64le(&mut header, 32, total_sectors - 1);
    poke_u64le(&mut header, 40, 34);
    poke_u64le(&mut header, 48, total_sectors - 34);
    copy_into(
        &mut header,
        &encode_guid_le("AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE"),
        56,
    );
    poke_u64le(&mut header, 72, 2);
    poke_u32le(&mut header, 80, 128);
    poke_u32le(&mut header, 84, 128);
    poke_u32le(&mut header, 88, crc32(&entry_table));
    let header_crc = crc32(&header[0..92]);
    poke_u32le(&mut header, 16, header_crc);
    copy_into(img, &header, 512);
}

// ---------------------------------------------------------------------------
// buildMftRecord
// ---------------------------------------------------------------------------

struct MftRecordOptions<'a> {
    in_use: bool,
    is_directory: bool,
    parent_record_num: u32,
    name: &'a str,
    resident_content: Option<&'a [u8]>,
    non_resident_run: Option<(u32, u16, u64)>, // {lcn, clusterCount, fileSize}
}

fn build_mft_record(record_num: u32, options: &MftRecordOptions) -> Vec<u8> {
    let mut rec = vec![0u8; 1024];
    write_ascii(&mut rec, 0, "FILE");
    let usa_offset = 48usize;
    let usa_count: u16 = 3; // 1 USN + 2 palabras de sector (1024 / 512 = 2)
    poke_u16le(&mut rec, 4, usa_offset as u16);
    poke_u16le(&mut rec, 6, usa_count);
    poke_u16le(&mut rec, 20, 56); // offset del primer atributo
    poke_u16le(
        &mut rec,
        22,
        (if options.in_use { 0x01 } else { 0x00 })
            | (if options.is_directory { 0x02 } else { 0x00 }),
    );
    poke_u32le(&mut rec, 28, 1024);
    poke_u32le(&mut rec, 44, record_num);

    let usn: u16 = 0x0001 + (record_num % 20) as u16;
    poke_u16le(&mut rec, usa_offset, usn);
    poke_u16le(&mut rec, usa_offset + 2, 0x0000);
    poke_u16le(&mut rec, usa_offset + 4, 0x0000);

    let mut off = 56usize;

    // 0x10 $STANDARD_INFORMATION (residente)
    let si_len = 72usize;
    poke_u32le(&mut rec, off, 0x10);
    poke_u32le(&mut rec, off + 4, si_len as u32);
    poke_u8(&mut rec, off + 8, 0); // residente
    poke_u32le(&mut rec, off + 16, 48);
    poke_u16le(&mut rec, off + 20, 24);
    // Windows FILETIME para 2026-11-20T12:00:00Z -> ~134081136000000000
    let ft = 134_081_136_000_000_000u64 + (record_num as u64 * 600_000_000);
    poke_u64le(&mut rec, off + 24, ft);
    poke_u64le(&mut rec, off + 32, ft);
    off += si_len;

    // 0x30 $FILE_NAME (residente)
    let name_buf = utf16le_bytes(options.name);
    let fn_content_len = 66 + name_buf.len();
    let fn_attr_len = (24 + fn_content_len).div_ceil(8) * 8;
    poke_u32le(&mut rec, off, 0x30);
    poke_u32le(&mut rec, off + 4, fn_attr_len as u32);
    poke_u8(&mut rec, off + 8, 0);
    poke_u32le(&mut rec, off + 16, fn_content_len as u32);
    poke_u16le(&mut rec, off + 20, 24);
    let fn_body = off + 24;
    poke_u32le(&mut rec, fn_body, options.parent_record_num);
    poke_u64le(&mut rec, fn_body + 8, ft);
    poke_u64le(&mut rec, fn_body + 16, ft);
    let declared_size: u64 = if let Some(content) = options.resident_content {
        content.len() as u64
    } else {
        options.non_resident_run.map(|r| r.2).unwrap_or(0)
    };
    poke_u64le(&mut rec, fn_body + 48, declared_size);
    poke_u8(&mut rec, fn_body + 64, options.name.len() as u8);
    poke_u8(&mut rec, fn_body + 65, 1); // namespace Win32
    copy_into(&mut rec, &name_buf, fn_body + 66);
    off += fn_attr_len;

    // 0x80 $DATA
    if !options.is_directory {
        if let Some(content) = options.resident_content {
            let data_attr_len = (24 + content.len()).div_ceil(8) * 8;
            if off + data_attr_len + 8 <= 1000 {
                poke_u32le(&mut rec, off, 0x80);
                poke_u32le(&mut rec, off + 4, data_attr_len as u32);
                poke_u8(&mut rec, off + 8, 0); // residente
                poke_u32le(&mut rec, off + 16, content.len() as u32);
                poke_u16le(&mut rec, off + 20, 24);
                copy_into(&mut rec, content, off + 24);
                off += data_attr_len;
            }
        } else if let Some((lcn, cluster_count, file_size)) = options.non_resident_run {
            // Data run único con longitud/offset de tamaño variable (mínimo de
            // bytes necesarios), como los que emite NTFS para valores pequeños.
            fn encode_uint(value: u64) -> Vec<u8> {
                let mut out = Vec::new();
                let mut v = value;
                loop {
                    out.push((v & 0xff) as u8);
                    v >>= 8;
                    if v == 0 {
                        break;
                    }
                }
                out
            }
            let len_bytes = encode_uint(cluster_count as u64);
            let off_bytes = encode_uint(lcn as u64);
            let mut run_buf: Vec<u8> = Vec::new();
            run_buf.push(((off_bytes.len() as u8) << 4) | (len_bytes.len() as u8));
            run_buf.extend_from_slice(&len_bytes);
            run_buf.extend_from_slice(&off_bytes);
            run_buf.push(0x00);
            let attr_len = (64 + run_buf.len()).div_ceil(8) * 8;
            poke_u32le(&mut rec, off, 0x80);
            poke_u32le(&mut rec, off + 4, attr_len as u32);
            poke_u8(&mut rec, off + 8, 1); // no residente
            poke_u16le(&mut rec, off + 32, 64); // offset de los data runs
            poke_u64le(&mut rec, off + 48, file_size);
            copy_into(&mut rec, &run_buf, off + 64);
            off += attr_len;
        }
    }

    // Marcador de fin
    poke_u32le(&mut rec, off, 0xffff_ffff);

    // Fixups USA al final de ambos sectores de 512B
    let w510 = u16::from_le_bytes([rec[510], rec[511]]);
    let w1022 = u16::from_le_bytes([rec[1022], rec[1023]]);
    poke_u16le(&mut rec, usa_offset + 2, w510);
    poke_u16le(&mut rec, usa_offset + 4, w1022);
    poke_u16le(&mut rec, 510, usn);
    poke_u16le(&mut rec, 1022, usn);

    rec
}

// ---------------------------------------------------------------------------
// artefactos sintéticos para carving
// ---------------------------------------------------------------------------

fn make_png_chunk(chunk_type: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + data.len());
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    let mut crc_input = chunk_type.to_vec();
    crc_input.extend_from_slice(data);
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    out.extend_from_slice(&crc32(&crc_input).to_be_bytes());
    out
}

fn build_synthetic_png(label: &str) -> Vec<u8> {
    // PNG mínimo estructuralmente válido: firma + IHDR + tEXt + IDAT + IEND
    let sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
    let mut ihdr_data = vec![0u8; 13];
    ihdr_data[0..4].copy_from_slice(&2u32.to_be_bytes());
    ihdr_data[4..8].copy_from_slice(&2u32.to_be_bytes());
    ihdr_data[8] = 8;
    ihdr_data[9] = 2;
    let text_payload = format!("SectorGuard\x00{label}").into_bytes();
    let idat_payload: [u8; 11] = [
        0x78, 0x9c, 0x63, 0x60, 0x00, 0x02, 0x00, 0x00, 0x0d, 0x00, 0x01,
    ];
    let mut out = Vec::new();
    out.extend_from_slice(&sig);
    out.extend_from_slice(&make_png_chunk(b"IHDR", &ihdr_data));
    out.extend_from_slice(&make_png_chunk(b"tEXt", &text_payload));
    out.extend_from_slice(&make_png_chunk(b"IDAT", &idat_payload));
    out.extend_from_slice(&make_png_chunk(b"IEND", &[]));
    out
}

fn build_synthetic_pdf(title: &str) -> Vec<u8> {
    let body = format!(
        "%PDF-1.4\n\
         1 0 obj\n<< /Type /Catalog /Pages 2 0 R /Title ({title}) >>\nendobj\n\
         2 0 obj\n<< /Type /Pages /Count 1 /Kids [3 0 R] >>\nendobj\n\
         3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] >>\nendobj\n\
         trailer\n<< /Root 1 0 R >>\n%%EOF\n"
    );
    body.into_bytes()
}

fn build_synthetic_jpeg(comment: &str) -> Vec<u8> {
    let soi: [u8; 20] = [
        0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01, 0x01, 0x00, 0x00,
        0x01, 0x00, 0x01, 0x00, 0x00,
    ];
    let com_bytes = comment.as_bytes();
    let mut com_marker: Vec<u8> = vec![0xff, 0xfe];
    com_marker.extend_from_slice(&((com_bytes.len() + 2) as u16).to_be_bytes());
    com_marker.extend_from_slice(com_bytes);
    let mut out = Vec::new();
    out.extend_from_slice(&soi);
    out.extend_from_slice(&com_marker);
    out.extend_from_slice(&[0xff, 0xd9]);
    out
}

// ---------------------------------------------------------------------------
// constructores de imágenes
// ---------------------------------------------------------------------------

fn create_healthy_ntfs_gpt_image(file_path: &std::path::Path) -> std::io::Result<()> {
    let total_sectors: u64 = 16384; // 8 MiB
    let mut img = vec![0u8; (total_sectors * 512) as usize];
    let part_start_lba: u64 = 2048;
    let part_sectors: u64 = 14000;

    write_protective_mbr_and_gpt(
        &mut img,
        total_sectors,
        &[GptPartition {
            name: "Datos_Trabajo_NTFS",
            type_guid: "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            first_lba: part_start_lba,
            last_lba: part_start_lba + part_sectors - 1,
        }],
    );

    // NTFS $Boot en partStartLba
    let boot_off = (part_start_lba * 512) as usize;
    write_ascii(&mut img, boot_off + 3, "NTFS    ");
    poke_u16le(&mut img, boot_off + 11, 512); // bytesPerSector
    poke_u8(&mut img, boot_off + 13, 8); // sectorsPerCluster -> clústeres de 4096B
    poke_u64le(&mut img, boot_off + 40, part_sectors - 1);
    poke_u64le(&mut img, boot_off + 48, 4); // $MFT en LCN 4
    poke_i8(&mut img, boot_off + 64, -10); // registro MFT = 2^10 = 1024B
    poke_u16le(&mut img, boot_off + 510, 0xaa55);

    let bytes_per_cluster = 4096usize;
    let mft_base_off = boot_off + 4 * bytes_per_cluster;

    // Payloads no residentes en LCN 20 y LCN 22
    let deleted_report_payload = "INFORME FORENSE CONFIDENCIAL - RECUPERADO DE CLUSTER NO RESIDENTE\n\
         Proyecto: Auditoría Q4 2026\n\
         Estado: Este archivo fue eliminado de la tabla $MFT pero sus clústeres de datos permanecieron intactos.\n"
    .repeat(12)
    .into_bytes();
    copy_into(
        &mut img,
        &deleted_report_payload,
        boot_off + 20 * bytes_per_cluster,
    );

    let active_csv_payload =
        "fecha,concepto,importe_eur\n2026-10-01,Licencia Laboratorio,1450.00\n2026-10-15,Discos Destino SATA,320.00\n"
            .as_bytes();
    copy_into(
        &mut img,
        active_csv_payload,
        boot_off + 22 * bytes_per_cluster,
    );

    // Artefactos huérfanos sin asignar para Carving Nivel 4
    let png = build_synthetic_png("Captura_Sin_MFT_NTFS");
    copy_into(&mut img, &png, boot_off + 40 * bytes_per_cluster);
    let pdf = build_synthetic_pdf("Factura_Huerfana_2026");
    copy_into(&mut img, &pdf, boot_off + 44 * bytes_per_cluster);

    let mut records: Vec<(u32, Vec<u8>)> = vec![
        (
            0,
            build_mft_record(
                0,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: false,
                    parent_record_num: 5,
                    name: "$MFT",
                    resident_content: None,
                    non_resident_run: Some((4, 8, 32 * 1024)),
                },
            ),
        ),
        (
            5,
            build_mft_record(
                5,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: true,
                    parent_record_num: 5,
                    name: ".",
                    resident_content: None,
                    non_resident_run: None,
                },
            ),
        ),
        (
            20,
            build_mft_record(
                20,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: true,
                    parent_record_num: 5,
                    name: "Documentos",
                    resident_content: None,
                    non_resident_run: None,
                },
            ),
        ),
        (
            21,
            build_mft_record(
                21,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: true,
                    parent_record_num: 5,
                    name: "Proyectos",
                    resident_content: None,
                    non_resident_run: None,
                },
            ),
        ),
        (
            22,
            build_mft_record(
                22,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: false,
                    parent_record_num: 20,
                    name: "contrato_2026.txt",
                    resident_content: Some(
                        "Contrato de servicios técnicos 2026 — Archivo activo residente en $MFT.\n"
                            .as_bytes(),
                    ),
                    non_resident_run: None,
                },
            ),
        ),
        (
            23,
            build_mft_record(
                23,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: false,
                    parent_record_num: 20,
                    name: "presupuesto_2026.csv",
                    resident_content: None,
                    non_resident_run: Some((22, 1, active_csv_payload.len() as u64)),
                },
            ),
        ),
        (
            24,
            build_mft_record(
                24,
                &MftRecordOptions {
                    in_use: false, // ¡archivo residente ELIMINADO!
                    is_directory: false,
                    parent_record_num: 21,
                    name: "clave_respaldo_borrada.txt",
                    resident_content: Some(
                        "RESPALDO_LOCAL_RECUPERABLE: Token-LAB-2026-9941\n".as_bytes(),
                    ),
                    non_resident_run: None,
                },
            ),
        ),
        (
            25,
            build_mft_record(
                25,
                &MftRecordOptions {
                    in_use: false, // ¡archivo NO residente ELIMINADO!
                    is_directory: false,
                    parent_record_num: 21,
                    name: "informe_confidencial_eliminado.txt",
                    resident_content: None,
                    non_resident_run: Some((20, 1, deleted_report_payload.len() as u64)),
                },
            ),
        ),
    ];

    for (idx, rec_buf) in records.drain(..) {
        copy_into(&mut img, &rec_buf, mft_base_off + (idx as usize) * 1024);
    }

    std::fs::write(file_path, img)
}

struct Fat32DirEntryOptions<'a> {
    short_name11: &'a str,
    lfn_name: Option<&'a str>,
    is_deleted: bool,
    is_directory: bool,
    start_cluster: u32,
    file_size: u32,
}

fn write_fat32_dir_entry(img: &mut [u8], offset: usize, options: &Fat32DirEntryOptions) -> usize {
    let mut cursor = offset;
    if let Some(lfn) = options.lfn_name {
        let lfn_chars: Vec<u16> = lfn.encode_utf16().collect();
        let chunks = lfn_chars.len().div_ceil(13);
        let mut seq = chunks;
        while seq >= 1 {
            let mut lfn_buf = vec![0xffu8; 32];
            poke_u8(
                &mut lfn_buf,
                0,
                if options.is_deleted {
                    0xe5
                } else if seq == chunks {
                    seq as u8 | 0x40
                } else {
                    seq as u8
                },
            );
            poke_u8(&mut lfn_buf, 11, 0x0f);
            poke_u8(&mut lfn_buf, 12, 0x00);
            poke_u8(&mut lfn_buf, 13, 0x00);
            poke_u16le(&mut lfn_buf, 26, 0);

            let start_idx = (seq - 1) * 13;
            let char_offsets = [1usize, 3, 5, 7, 9, 14, 16, 18, 20, 22, 24, 28, 30];
            for (c, &char_off) in char_offsets.iter().enumerate() {
                let ch_idx = start_idx + c;
                let code: u16 = if ch_idx < lfn_chars.len() {
                    lfn_chars[ch_idx]
                } else if ch_idx == lfn_chars.len() {
                    0x0000
                } else {
                    0xffff
                };
                poke_u16le(&mut lfn_buf, char_off, code);
            }
            copy_into(img, &lfn_buf, cursor);
            cursor += 32;
            seq -= 1;
        }
    }

    let mut ent = vec![0u8; 32];
    let mut short = options.short_name11.to_string();
    while short.len() < 11 {
        short.push(' ');
    }
    short.truncate(11);
    write_ascii(&mut ent, 0, &short);
    if options.is_deleted {
        ent[0] = 0xe5;
    }
    ent[11] = if options.is_directory { 0x10 } else { 0x20 };
    // Fecha DOS 2026-11-20 => ((2026-1980)<<9)|(11<<5)|20 = 23924
    poke_u16le(&mut ent, 16, 23924);
    poke_u16le(&mut ent, 24, 23924);
    poke_u16le(
        &mut ent,
        20,
        ((options.start_cluster >> 16) & 0xffff) as u16,
    );
    poke_u16le(&mut ent, 26, (options.start_cluster & 0xffff) as u16);
    poke_u32le(&mut ent, 28, options.file_size);
    copy_into(img, &ent, cursor);
    // Devolvemos el avance RELATIVO al inicio de la entrada (el llamador ya
    // suma la base del clúster; el TS trabaja sobre un buffer propio 0-based).
    cursor + 32 - offset
}

fn create_usb_fat32_image(file_path: &std::path::Path) -> std::io::Result<()> {
    let total_sectors: u64 = 16384; // 8 MiB
    let mut img = vec![0u8; (total_sectors * 512) as usize];
    let part_start: u64 = 2048;
    let part_sectors: u64 = 14000;

    // MBR
    poke_u8(&mut img, 446 + 4, 0x0c); // FAT32 LBA
    poke_u32le(&mut img, 446 + 8, part_start as u32);
    poke_u32le(&mut img, 446 + 12, part_sectors as u32);
    poke_u16le(&mut img, 510, 0xaa55);

    let vbr_off = (part_start * 512) as usize;
    poke_u16le(&mut img, vbr_off + 11, 512);
    poke_u8(&mut img, vbr_off + 13, 8); // clústeres de 4096B
    poke_u16le(&mut img, vbr_off + 14, 32); // sectores reservados
    poke_u8(&mut img, vbr_off + 16, 2); // 2 FATs
    poke_u32le(&mut img, vbr_off + 36, 64); // sectores por FAT
    poke_u32le(&mut img, vbr_off + 44, 2); // clúster raíz 2
    write_ascii(&mut img, vbr_off + 71, "USB_RESPALDO");
    write_ascii(&mut img, vbr_off + 82, "FAT32   ");
    poke_u16le(&mut img, vbr_off + 510, 0xaa55);

    let fat_off = vbr_off + 32 * 512;
    let data_off = vbr_off + (32 + 2 * 64) * 512;
    let cluster_off = |c: u64| data_off + ((c - 2) as usize) * 4096;

    // Entradas FAT: 2=raíz EOC, 3=subdir EOC, 4=archivo activo EOC,
    // 5=borrado (0 en FAT), 6=borrado (0 en FAT)
    poke_u32le(&mut img, fat_off, 0x0fff_fff8);
    poke_u32le(&mut img, fat_off + 4, 0x0fff_ffff);
    poke_u32le(&mut img, fat_off + 8, 0x0fff_ffff); // clúster 2 (raíz)
    poke_u32le(&mut img, fat_off + 12, 0x0fff_ffff); // clúster 3 (subdir Fotos)
    poke_u32le(&mut img, fat_off + 16, 0x0fff_ffff); // clúster 4 (readme activo)

    let mut cur = 0usize;
    cur += write_fat32_dir_entry(
        &mut img,
        cluster_off(2) + cur,
        &Fat32DirEntryOptions {
            short_name11: "FOTOS      ",
            lfn_name: Some("Fotos_Vacaciones"),
            is_deleted: false,
            is_directory: true,
            start_cluster: 3,
            file_size: 0,
        },
    );
    let readme_buf = "Índice USB FAT32 — Archivo activo intacto.\n".as_bytes();
    copy_into(&mut img, readme_buf, cluster_off(4));
    cur += write_fat32_dir_entry(
        &mut img,
        cluster_off(2) + cur,
        &Fat32DirEntryOptions {
            short_name11: "LEEME   TXT",
            lfn_name: Some("leeme_usb.txt"),
            is_deleted: false,
            is_directory: false,
            start_cluster: 4,
            file_size: readme_buf.len() as u32,
        },
    );

    let deleted_notes = "NOTAS PERSONALES BORRADAS (FAT32 0xE5)\nRecuperadas desde clúster 5 aunque la entrada fue marcada como eliminada.\n".as_bytes();
    copy_into(&mut img, deleted_notes, cluster_off(5));
    write_fat32_dir_entry(
        &mut img,
        cluster_off(2) + cur,
        &Fat32DirEntryOptions {
            short_name11: "NOTAS   MD ",
            lfn_name: Some("notas_borradas.md"),
            is_deleted: true,
            is_directory: false,
            start_cluster: 5,
            file_size: deleted_notes.len() as u32,
        },
    );

    // Subdirectorio (clúster 3)
    let deleted_photo_idx =
        "IMG_2026_001.JPG -> Sector 3044\nIMG_2026_002.JPG -> Sector 3120\n".as_bytes();
    copy_into(&mut img, deleted_photo_idx, cluster_off(6));
    write_fat32_dir_entry(
        &mut img,
        cluster_off(3),
        &Fat32DirEntryOptions {
            short_name11: "INDICE  TXT",
            lfn_name: Some("fotos_viaje_indice.txt"),
            is_deleted: true,
            is_directory: false,
            start_cluster: 6,
            file_size: deleted_photo_idx.len() as u32,
        },
    );

    // Clústeres sin asignar con firmas JPEG y PNG huérfanas para Carving Nivel 4
    let jpeg = build_synthetic_jpeg("Camara_USB_Vacaciones_2026");
    copy_into(&mut img, &jpeg, cluster_off(10));
    let png = build_synthetic_png("Miniatura_Carving_FAT32");
    copy_into(&mut img, &png, cluster_off(12));

    std::fs::write(file_path, img)
}

struct ExfatEntrySetOptions<'a> {
    name: &'a str,
    is_deleted: bool,
    is_directory: bool,
    first_cluster: u32,
    data_length: u64,
    no_fat_chain: bool,
}

fn write_exfat_entry_set(img: &mut [u8], offset: usize, options: &ExfatEntrySetOptions) -> usize {
    let name_len = options.name.chars().count();
    let name_slots = name_len.div_ceil(15);
    let secondary_count = 1 + name_slots;

    // Entrada primaria de archivo (0x85 activa / 0x05 borrada)
    let mut file_ent = vec![0u8; 32];
    file_ent[0] = if options.is_deleted { 0x05 } else { 0x85 };
    file_ent[1] = secondary_count as u8;
    poke_u16le(
        &mut file_ent,
        4,
        if options.is_directory { 0x10 } else { 0x20 },
    );
    poke_u16le(&mut file_ent, 10, 23924);
    poke_u16le(&mut file_ent, 14, 23924);
    copy_into(img, &file_ent, offset);

    // Stream Extension (0xC0 activa / 0x40 borrada)
    let mut stream_ent = vec![0u8; 32];
    stream_ent[0] = if options.is_deleted { 0x40 } else { 0xc0 };
    stream_ent[1] = 0x01 | (if options.no_fat_chain { 0x02 } else { 0x00 });
    stream_ent[3] = name_len as u8;
    poke_u32le(&mut stream_ent, 20, options.first_cluster);
    poke_u64le(&mut stream_ent, 24, options.data_length);
    copy_into(img, &stream_ent, offset + 32);

    // Entradas de nombre de archivo (0xC1 activas / 0x41 borradas)
    for s in 0..name_slots {
        let mut name_ent = vec![0u8; 32];
        name_ent[0] = if options.is_deleted { 0x41 } else { 0xc1 };
        let start = s * 15;
        let end = (start + 15).min(name_len);
        let slice: Vec<u8> = options
            .name
            .chars()
            .skip(start)
            .take(end - start)
            .flat_map(|c| {
                c.to_string()
                    .encode_utf16()
                    .flat_map(|u| u.to_le_bytes())
                    .collect::<Vec<u8>>()
            })
            .collect();
        copy_into(&mut name_ent, &slice, 2);
        copy_into(img, &name_ent, offset + (2 + s) * 32);
    }

    // Avance relativo al inicio del EntrySet (el llamador suma la base).
    (1 + secondary_count) * 32
}

fn create_exfat_corrupt_test_image(file_path: &std::path::Path) -> std::io::Result<()> {
    let total_sectors: u64 = 16384;
    let mut img = vec![0u8; (total_sectors * 512) as usize];
    let part_start: u64 = 2048;
    let part_sectors: u64 = 14000;

    poke_u8(&mut img, 446 + 4, 0x07);
    poke_u32le(&mut img, 446 + 8, part_start as u32);
    poke_u32le(&mut img, 446 + 12, part_sectors as u32);
    poke_u16le(&mut img, 510, 0xaa55);

    let vbr_off = (part_start * 512) as usize;
    write_ascii(&mut img, vbr_off + 3, "EXFAT   ");
    poke_u32le(&mut img, vbr_off + 80, 24); // fatOffsetSectors
    poke_u32le(&mut img, vbr_off + 84, 32); // fatLengthSectors
    poke_u32le(&mut img, vbr_off + 88, 64); // clusterHeapOffsetSectors
    poke_u32le(&mut img, vbr_off + 92, 1500); // clusterCount
    poke_u32le(&mut img, vbr_off + 96, 2); // rootDirCluster
    poke_u8(&mut img, vbr_off + 108, 9); // sector de 512B
    poke_u8(&mut img, vbr_off + 109, 3); // 8 sectores/clúster -> 4096B
    poke_u16le(&mut img, vbr_off + 510, 0xaa55);

    let fat_off = vbr_off + 24 * 512;
    let heap_off = vbr_off + 64 * 512;
    let cluster_off = |c: u64| heap_off + ((c - 2) as usize) * 4096;

    // Clúster de raíz 2 -> EOC
    poke_u32le(&mut img, fat_off + 8, 0xffff_ffff);
    // Ciclo FAT intencional para el clúster 8 -> 9 -> 8 (¡prueba de estructura corrupta!)
    poke_u32le(&mut img, fat_off + 8 * 4, 9);
    poke_u32le(&mut img, fat_off + 9 * 4, 8);

    let root_start = cluster_off(2);
    let mut cur = 0usize;

    let active_exfat = "Archivo activo exFAT SDXC — Grabación de campo OK.\n".as_bytes();
    copy_into(&mut img, active_exfat, cluster_off(4));
    cur += write_exfat_entry_set(
        &mut img,
        root_start + cur,
        &ExfatEntrySetOptions {
            name: "bitacora_sd.txt",
            is_deleted: false,
            is_directory: false,
            first_cluster: 4,
            data_length: active_exfat.len() as u64,
            no_fat_chain: true,
        },
    );

    let deleted_exfat = "CLIP_0042_RECUPERABLE: Metadatos de cámara SD borrados.\n".as_bytes();
    copy_into(&mut img, deleted_exfat, cluster_off(5));
    cur += write_exfat_entry_set(
        &mut img,
        root_start + cur,
        &ExfatEntrySetOptions {
            name: "clip_0042_borrado.log",
            is_deleted: true,
            is_directory: false,
            first_cluster: 5,
            data_length: deleted_exfat.len() as u64,
            no_fat_chain: true,
        },
    );

    // Archivo que apunta al ciclo FAT intencional (clúster 8 <-> 9)
    cur += write_exfat_entry_set(
        &mut img,
        root_start + cur,
        &ExfatEntrySetOptions {
            name: "cadena_ciclica_corrupta.bin",
            is_deleted: false,
            is_directory: false,
            first_cluster: 8,
            data_length: 8192,
            no_fat_chain: false,
        },
    );

    // Entrada 0x85 truncada intencionalmente que reclama 20 entradas
    // secundarias cerca del fin del clúster
    if root_start + cur + 1 < img.len() {
        img[root_start + cur] = 0x85;
        img[root_start + cur + 1] = 200;
    }

    std::fs::write(file_path, img)
}

fn create_bitlocker_ssd_image(file_path: &std::path::Path) -> std::io::Result<()> {
    let total_sectors: u64 = 16384;
    let mut img = vec![0u8; (total_sectors * 512) as usize];
    write_protective_mbr_and_gpt(
        &mut img,
        total_sectors,
        &[GptPartition {
            name: "Sistema_NVMe_Cifrado",
            type_guid: "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            first_lba: 2048,
            last_lba: 16000,
        }],
    );

    let vbr_off = 2048 * 512;
    write_ascii(&mut img, vbr_off + 3, "-FVE-FS-");
    poke_u16le(&mut img, vbr_off + 11, 512);
    poke_u16le(&mut img, vbr_off + 510, 0xaa55);

    std::fs::write(file_path, img)
}

fn create_failing_hdd_image(file_path: &std::path::Path) -> std::io::Result<()> {
    create_usb_fat32_image(file_path)
}

fn create_degraded_pending_hdd_image(file_path: &std::path::Path) -> std::io::Result<()> {
    let total_sectors: u64 = 16384; // 8 MiB
    let mut img = vec![0u8; (total_sectors * 512) as usize];
    let part_start_lba: u64 = 2048;
    let part_sectors: u64 = 14000;

    write_protective_mbr_and_gpt(
        &mut img,
        total_sectors,
        &[GptPartition {
            name: "Volumen_Degradado_NTFS",
            type_guid: "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7",
            first_lba: part_start_lba,
            last_lba: part_start_lba + part_sectors - 1,
        }],
    );

    let boot_off = (part_start_lba * 512) as usize;
    write_ascii(&mut img, boot_off + 3, "NTFS    ");
    poke_u16le(&mut img, boot_off + 11, 512);
    poke_u8(&mut img, boot_off + 13, 8);
    poke_u64le(&mut img, boot_off + 40, part_sectors - 1);
    poke_u64le(&mut img, boot_off + 48, 4);
    poke_i8(&mut img, boot_off + 64, -10);
    poke_u16le(&mut img, boot_off + 510, 0xaa55);

    let bytes_per_cluster = 4096usize;
    let mft_base_off = boot_off + 4 * bytes_per_cluster;

    let active_data = "REGISTRO CONTABLE ACTIVO 2026 — Ocupa el clúster 22 previamente liberado.\n"
        .repeat(4)
        .into_bytes();
    copy_into(&mut img, &active_data, boot_off + 22 * bytes_per_cluster);

    let intact_deleted_data =
        "RESPALDO INTACTO ANTES DE IMAGEN: Clúster 24 libre y aún no sobrescrito.\n".as_bytes();
    copy_into(
        &mut img,
        intact_deleted_data,
        boot_off + 24 * bytes_per_cluster,
    );

    // Artefactos embebidos para el flujo Nivel 3 -> Nivel 4:
    // ¡el LBA 2306 está dentro de la zona lenta transitoria [2304..2319],
    // omitida por Nivel 2 y rescatada por Nivel 3!
    let pdf = build_synthetic_pdf("Evidencia_Rescatada_Nivel3_LBA2306");
    copy_into(&mut img, &pdf, 2306 * 512);
    let png = build_synthetic_png("Diagrama_Auditoria_Nivel4");
    copy_into(&mut img, &png, boot_off + 42 * bytes_per_cluster);
    let jpeg = build_synthetic_jpeg("Evidencia_Fotografica_Nivel4");
    copy_into(&mut img, &jpeg, boot_off + 46 * bytes_per_cluster);

    let mut records: Vec<(u32, Vec<u8>)> = vec![
        (
            0,
            build_mft_record(
                0,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: false,
                    parent_record_num: 5,
                    name: "$MFT",
                    resident_content: None,
                    non_resident_run: Some((4, 8, 32 * 1024)),
                },
            ),
        ),
        (
            5,
            build_mft_record(
                5,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: true,
                    parent_record_num: 5,
                    name: ".",
                    resident_content: None,
                    non_resident_run: None,
                },
            ),
        ),
        (
            20,
            build_mft_record(
                20,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: true,
                    parent_record_num: 5,
                    name: "Auditoria",
                    resident_content: None,
                    non_resident_run: None,
                },
            ),
        ),
        (
            21,
            build_mft_record(
                21,
                &MftRecordOptions {
                    in_use: true,
                    is_directory: false,
                    parent_record_num: 20,
                    name: "contabilidad_actual.csv",
                    resident_content: None,
                    non_resident_run: Some((22, 1, active_data.len() as u64)),
                },
            ),
        ),
        (
            22,
            build_mft_record(
                22,
                &MftRecordOptions {
                    in_use: false, // ¡ELIMINADO y SOBRESCRITO en LCN 22!
                    is_directory: false,
                    parent_record_num: 20,
                    name: "borrador_sobrescrito.txt",
                    resident_content: None,
                    non_resident_run: Some((22, 1, 240)),
                },
            ),
        ),
        (
            23,
            build_mft_record(
                23,
                &MftRecordOptions {
                    in_use: false, // ¡ELIMINADO y aún intacto en LCN 24!
                    is_directory: false,
                    parent_record_num: 20,
                    name: "borrador_intacto.txt",
                    resident_content: None,
                    non_resident_run: Some((24, 1, intact_deleted_data.len() as u64)),
                },
            ),
        ),
    ];

    for (idx, rec_buf) in records.drain(..) {
        copy_into(&mut img, &rec_buf, mft_base_off + (idx as usize) * 1024);
    }
    std::fs::write(file_path, img)
}

// ---------------------------------------------------------------------------
// LAB_SAMPLES
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct LabSampleSpec {
    pub device_id: &'static str,
    pub filename: &'static str,
    pub profile: DeviceHardwareProfile,
    pub builder: fn(&std::path::Path) -> std::io::Result<()>,
}

#[allow(clippy::too_many_arguments)] // helper de laboratorio: espejo de SmartTelemetry
fn smart(
    supported: bool,
    temp: Option<i64>,
    hours: Option<i64>,
    reallocated: i64,
    pending: i64,
    uncorrectable: i64,
    latency: f64,
    timeouts: i64,
    trim: bool,
    mech: bool,
    attributes: Vec<SmartAttribute>,
) -> SmartTelemetry {
    SmartTelemetry {
        smart_supported: supported,
        temperature_c: temp,
        power_on_hours: hours,
        reallocated_sectors: reallocated,
        pending_sectors: pending,
        uncorrectable_sectors: uncorrectable,
        read_latency_ms_p95: latency,
        io_timeouts_observed: timeouts,
        trim_enabled_likely: trim,
        mechanical_symptoms: mech,
        attributes,
    }
}

fn attr(
    id: i64,
    name: &str,
    raw: f64,
    normalized: i64,
    threshold: i64,
    status: RiskLevel,
    unit: Option<&str>,
) -> SmartAttribute {
    SmartAttribute {
        id,
        name: name.to_string(),
        raw_value: raw,
        normalized,
        threshold,
        status,
        unit: unit.map(|u| u.to_string()),
    }
}

pub const SAMPLE_IMAGE_VERSION: u64 = 2;

pub static LAB_SAMPLES: std::sync::LazyLock<Vec<LabSampleSpec>> = std::sync::LazyLock::new(|| {
    vec![
    LabSampleSpec {
        device_id: "lab-ntfs-gpt-01",
        filename: "lab_01_healthy_ntfs_gpt.img",
        builder: create_healthy_ntfs_gpt_image,
        profile: DeviceHardwareProfile {
            model: "WDC WD2003FZEX-00SRLA0 (Imagen GPT/NTFS)".to_string(),
            serial_number: "WD-WMC6N0F91021".to_string(),
            interface_type: DeviceInterfaceType::SataHdd,
            description: "Disco HDD saludable con tabla GPT y volumen NTFS con archivos activos y eliminados en $MFT.".to_string(),
            simulated_bad_sectors: None,
            smart: smart(
                true, Some(34), Some(4120), 0, 0, 0, 14.0, 0, false, false,
                vec![
                    attr(5, "Reallocated_Sector_Ct", 0.0, 200, 140, RiskLevel::NOMINAL, None),
                    attr(194, "Temperature_Celsius", 34.0, 116, 0, RiskLevel::NOMINAL, Some("°C")),
                    attr(197, "Current_Pending_Sector", 0.0, 200, 0, RiskLevel::NOMINAL, None),
                    attr(198, "Offline_Uncorrectable", 0.0, 200, 0, RiskLevel::NOMINAL, None),
                ],
            ),
        },
    },
    LabSampleSpec {
        device_id: "lab-fat32-usb-02",
        filename: "lab_02_usb_fat32_deleted.img",
        builder: create_usb_fat32_image,
        profile: DeviceHardwareProfile {
            model: "SanDisk Ultra USB 3.0 (Imagen MBR/FAT32)".to_string(),
            serial_number: "4C53000124081911".to_string(),
            interface_type: DeviceInterfaceType::UsbFlash,
            description: "Pendrive USB con tabla MBR, partición FAT32, nombres largos LFN y entradas borradas 0xE5 recuperables.".to_string(),
            simulated_bad_sectors: None,
            smart: smart(false, None, None, 0, 0, 0, 22.0, 0, false, false, vec![]),
        },
    },
    LabSampleSpec {
        device_id: "lab-exfat-corrupt-03",
        filename: "lab_03_sd_exfat_corrupt.img",
        builder: create_exfat_corrupt_test_image,
        profile: DeviceHardwareProfile {
            model: "Lexar Professional SDXC UHS-II (exFAT + Daño)".to_string(),
            serial_number: "SDXC-99402811".to_string(),
            interface_type: DeviceInterfaceType::SdCard,
            description: "Tarjeta SDXC exFAT con archivos borrados 0x05 y estructuras corruptas intencionales (ciclo FAT y entrada truncada).".to_string(),
            simulated_bad_sectors: None,
            smart: smart(false, None, None, 0, 0, 0, 48.0, 0, true, false, vec![]),
        },
    },
    LabSampleSpec {
        device_id: "lab-nvme-bitlocker-04",
        filename: "lab_04_nvme_bitlocker_ssd.img",
        builder: create_bitlocker_ssd_image,
        profile: DeviceHardwareProfile {
            model: "Samsung SSD 980 PRO 1TB NVMe (BitLocker)".to_string(),
            serial_number: "S5GXNF0R819204".to_string(),
            interface_type: DeviceInterfaceType::Nvme,
            description: "Unidad NVMe con volumen cifrado BitLocker (-FVE-FS-) y advertencias reales de TRIM.".to_string(),
            simulated_bad_sectors: None,
            smart: smart(
                true, Some(41), Some(1980), 0, 0, 0, 3.0, 0, true, false,
                vec![
                    attr(5, "Media_Wearout_Indicator", 96.0, 96, 10, RiskLevel::NOMINAL, Some("%")),
                    attr(194, "Composite_Temperature", 41.0, 59, 0, RiskLevel::NOMINAL, Some("°C")),
                ],
            ),
        },
    },
    LabSampleSpec {
        device_id: "lab-failing-hdd-05",
        filename: "lab_05_failing_hdd_mechanical.img",
        builder: create_failing_hdd_image,
        profile: DeviceHardwareProfile {
            model: "Seagate Barracuda ST2000DM008 (Deterioro Crítico)".to_string(),
            serial_number: "ZFL1902K-FAIL".to_string(),
            interface_type: DeviceInterfaceType::SataHdd,
            description: "Disco HDD con sectores pendientes, reasignaciones, timeouts de lectura y síntomas mecánicos (activa recomendación de parada).".to_string(),
            simulated_bad_sectors: None,
            smart: smart(
                true, Some(52), Some(29450), 412, 64, 18, 640.0, 4, false, true,
                vec![
                    attr(5, "Reallocated_Sector_Ct", 412.0, 38, 10, RiskLevel::CRITICO, None),
                    attr(194, "Temperature_Celsius", 52.0, 48, 0, RiskLevel::PRECAUCION, Some("°C")),
                    attr(197, "Current_Pending_Sector", 64.0, 72, 0, RiskLevel::CRITICO, None),
                    attr(198, "Offline_Uncorrectable", 18.0, 80, 0, RiskLevel::CRITICO, None),
                ],
            ),
        },
    },
    LabSampleSpec {
        device_id: "lab-degraded-hdd-06",
        filename: "lab_06_degraded_hdd_pending.img",
        builder: create_degraded_pending_hdd_image,
        profile: DeviceHardwareProfile {
            model: "Toshiba DT01ACA100 (Sectores Pendientes · Nivel 3)".to_string(),
            serial_number: "TOS-9940-DEG".to_string(),
            interface_type: DeviceInterfaceType::SataHdd,
            description: "Disco HDD con sectores pendientes/reasignados sin daño mecánico (recomienda imagen Nivel 3 y muestra colisión de clústeres NTFS).".to_string(),
            simulated_bad_sectors: Some(vec![
                SimulatedBadZone {
                    start_lba: 2100,
                    count: 8,
                    recoverable_on_retry: true,
                    reason: "Timeout transitorio en pasada rápida (recuperable en Nivel 3)".to_string(),
                },
                SimulatedBadZone {
                    start_lba: 2304,
                    count: 16,
                    recoverable_on_retry: true,
                    reason: "Zona térmica inestable que contiene artefacto PDF rescatable mediante split + lectura inversa".to_string(),
                },
                SimulatedBadZone {
                    start_lba: 2500,
                    count: 2,
                    recoverable_on_retry: false,
                    reason: "Error ECC no corregible permanente en superficie de plato".to_string(),
                },
            ]),
            smart: smart(
                true, Some(45), Some(16200), 22, 14, 2, 235.0, 2, false, false,
                vec![
                    attr(5, "Reallocated_Sector_Ct", 22.0, 92, 10, RiskLevel::PRECAUCION, None),
                    attr(194, "Temperature_Celsius", 45.0, 55, 0, RiskLevel::NOMINAL, Some("°C")),
                    attr(197, "Current_Pending_Sector", 14.0, 90, 0, RiskLevel::CRITICO, None),
                    attr(198, "Offline_Uncorrectable", 2.0, 98, 0, RiskLevel::PRECAUCION, None),
                ],
            ),
        },
    },
]
});

// ---------------------------------------------------------------------------
// listExistingLabSampleImages / ensureLabSampleImages
// ---------------------------------------------------------------------------

fn lab_device_from_spec(
    spec: &LabSampleSpec,
    img_path: &std::path::Path,
    capacity_bytes: u64,
) -> DiskDevice {
    DiskDevice {
        id: None,
        device_id: spec.device_id.to_string(),
        display_name: spec.profile.model.clone(),
        model: spec.profile.model.clone(),
        serial_number: spec.profile.serial_number.clone(),
        interface_type: spec.profile.interface_type,
        capacity_bytes,
        sector_size: 512,
        total_sectors: capacity_bytes / 512,
        source_path: img_path.to_string_lossy().to_string(),
        is_sample_lab_image: true,
        is_read_only_verified: true,
        is_system_block_device: None,
        mount_point: None,
        read_only_access_note: None,
        source_sha256: None,
        description: spec.profile.description.clone(),
    }
}

pub fn list_existing_lab_sample_images(samples_dir: &std::path::Path) -> Vec<DiskDevice> {
    if !samples_dir.exists() {
        return Vec::new();
    }
    let mut devices: Vec<DiskDevice> = Vec::new();
    for spec in LAB_SAMPLES.iter() {
        let img_path = samples_dir.join(spec.filename);
        if !img_path.exists() {
            continue;
        }
        let stat = match std::fs::metadata(&img_path) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if !stat.is_file() {
            continue;
        }
        devices.push(lab_device_from_spec(spec, &img_path, stat.len()));
    }
    devices
}

fn bad_zones_json(zones: &[SimulatedBadZone]) -> Value {
    Value::Array(
        zones
            .iter()
            .map(|z| {
                json!({
                    "startLba": z.start_lba,
                    "count": z.count,
                    "recoverableOnRetry": z.recoverable_on_retry,
                    "reason": z.reason,
                })
            })
            .collect(),
    )
}

fn risk_str(r: &RiskLevel) -> &'static str {
    match r {
        RiskLevel::NOMINAL => "NOMINAL",
        RiskLevel::PRECAUCION => "PRECAUCION",
        RiskLevel::CRITICO => "CRITICO",
    }
}

fn smart_json(s: &SmartTelemetry) -> Value {
    json!({
        "smartSupported": s.smart_supported,
        "temperatureC": s.temperature_c,
        "powerOnHours": s.power_on_hours,
        "reallocatedSectors": s.reallocated_sectors,
        "pendingSectors": s.pending_sectors,
        "uncorrectableSectors": s.uncorrectable_sectors,
        "readLatencyMsP95": s.read_latency_ms_p95,
        "ioTimeoutsObserved": s.io_timeouts_observed,
        "trimEnabledLikely": s.trim_enabled_likely,
        "mechanicalSymptoms": s.mechanical_symptoms,
        "attributes": s.attributes.iter().map(|a| {
            let mut o = json!({
                "id": a.id,
                "name": a.name,
                "rawValue": a.raw_value,
                "normalized": a.normalized,
                "threshold": a.threshold,
                "status": risk_str(&a.status),
            });
            if let Some(u) = &a.unit {
                o["unit"] = json!(u);
            }
            o
        }).collect::<Vec<_>>(),
    })
}

fn interface_json(it: &DeviceInterfaceType) -> &'static str {
    match it {
        DeviceInterfaceType::Nvme => "NVME",
        DeviceInterfaceType::SataHdd => "SATA_HDD",
        DeviceInterfaceType::SataSsd => "SATA_SSD",
        DeviceInterfaceType::UsbFlash => "USB_FLASH",
        DeviceInterfaceType::SdCard => "SD_CARD",
        DeviceInterfaceType::RawImage => "RAW_IMAGE",
    }
}

/// Metadatos de muestra idénticos al TS: {...profile, imageVersion}.
fn profile_meta_json(spec: &LabSampleSpec) -> Value {
    let p = &spec.profile;
    let mut meta = json!({
        "model": p.model,
        "serialNumber": p.serial_number,
        "interfaceType": interface_json(&p.interface_type),
        "description": p.description,
        "smart": smart_json(&p.smart),
        "imageVersion": SAMPLE_IMAGE_VERSION,
    });
    match &p.simulated_bad_sectors {
        Some(z) if !z.is_empty() => {
            meta["simulatedBadSectors"] = bad_zones_json(z);
        }
        _ => {} // El TS esparce {...profile}: sin la clave, no se incluye.
    }
    meta
}

pub fn ensure_lab_sample_images(samples_dir: &std::path::Path) -> Vec<DiskDevice> {
    let _ = std::fs::create_dir_all(samples_dir);
    let mut devices: Vec<DiskDevice> = Vec::new();

    for spec in LAB_SAMPLES.iter() {
        let img_path = samples_dir.join(spec.filename);
        let meta_path = samples_dir.join(format!("{}.meta.json", spec.filename));
        let mut meta_version = 0u64;
        if meta_path.exists() {
            if let Ok(raw) = std::fs::read_to_string(&meta_path) {
                if let Ok(parsed) = serde_json::from_str::<Value>(&raw) {
                    meta_version = parsed
                        .get("imageVersion")
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0);
                }
            }
        }
        if (!img_path.exists() || meta_version != SAMPLE_IMAGE_VERSION)
            && (spec.builder)(&img_path).is_err()
        {
            // Igual que el TS (el builder lanza): interrumpir y propagar el fallo.
            return devices;
        }
        let _ = std::fs::write(
            &meta_path,
            serde_json::to_string_pretty(&profile_meta_json(spec))
                .unwrap_or_else(|_| "{}".to_string()),
        );
        let size = std::fs::metadata(&img_path).map(|s| s.len()).unwrap_or(0);
        devices.push(lab_device_from_spec(spec, &img_path, size));
    }

    devices
}

#[cfg(test)]
mod golden_corpus_tests {
    use super::*;

    /// Huellas SHA-256 de las imágenes sintéticas deterministas de `LAB_SAMPLES`.
    /// Son el "corpus dorado": si un cambio en el generador altera los bytes,
    /// estos hashes dejan de coincidir y hay que decidir si el cambio es
    /// intencionado (actualizar la tabla y `SAMPLE_IMAGE_VERSION`) o un bug.
    ///
    /// El corpus cubre: GPT+NTFS, MBR+FAT32 con borrados, exFAT corrupto,
    /// BitLocker/NVMe, HDD con fallo mecánico y HDD degradado. Nota: `lab_05`
    /// reutiliza intencionadamente el layout FAT32 de `lab_02` (solo cambia el
    /// perfil SMART), por eso comparten hash.
    const GOLDEN_SHA256: &[(&str, &str)] = &[
        (
            "lab_01_healthy_ntfs_gpt.img",
            "66a7da31cad8e34eed17a612dd628b243fe0086523c74dd069540b320766e2d7",
        ),
        (
            "lab_02_usb_fat32_deleted.img",
            "971a2826e24ee90d420ee73181b4aa3efacda32f48ee249c2983edca413860a8",
        ),
        (
            "lab_03_sd_exfat_corrupt.img",
            "1b75dbe6d7576f8e37f283ebbf2aa33741ce5fb0efefea8be71e96cd99e64f24",
        ),
        (
            "lab_04_nvme_bitlocker_ssd.img",
            "64f2b26be258ebc021417cb077b1a915689087340d048da5b0db3ec2c4b5fc36",
        ),
        (
            "lab_05_failing_hdd_mechanical.img",
            "971a2826e24ee90d420ee73181b4aa3efacda32f48ee249c2983edca413860a8",
        ),
        (
            "lab_06_degraded_hdd_pending.img",
            "a478807605616874a01f89ac6ec384251c8ae73ee142d82748c87cbeb549de84",
        ),
    ];

    fn corpus_dir(tag: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "zainder-golden-{}-{}-{}",
            tag,
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ))
    }

    #[test]
    fn lab_sample_images_match_golden_hashes() {
        let dir = corpus_dir("corpus");
        let _ = std::fs::remove_dir_all(&dir);
        let devices = ensure_lab_sample_images(&dir);
        assert_eq!(
            devices.len(),
            LAB_SAMPLES.len(),
            "deben generarse todas las imágenes del corpus"
        );

        let mut actual: Vec<(String, String, u64)> = Vec::new();
        for spec in LAB_SAMPLES.iter() {
            let path = dir.join(spec.filename);
            let hash = crate::util::sha256_file(&path).expect("SHA-256 de la imagen");
            let size = std::fs::metadata(&path).expect("metadata").len();
            actual.push((spec.filename.to_string(), hash, size));
        }

        if GOLDEN_SHA256.is_empty() {
            for (name, hash, size) in &actual {
                println!("GOLDEN_SHA256_ENTRY {name} {size} {hash}");
            }
            let _ = std::fs::remove_dir_all(&dir);
            panic!(
                "GOLDEN_SHA256 está vacío: copia las líneas GOLDEN_SHA256_ENTRY impresas \
                 arriba (ejecuta con --nocapture) en la constante del test"
            );
        }

        assert_eq!(
            GOLDEN_SHA256.len(),
            LAB_SAMPLES.len(),
            "la tabla dorada debe cubrir exactamente el corpus"
        );

        for (name, expected_hash) in GOLDEN_SHA256 {
            let found = actual
                .iter()
                .find(|(actual_name, _, _)| actual_name == name)
                .unwrap_or_else(|| panic!("falta la imagen {name} en el corpus generado"));
            assert_eq!(
                &found.1, expected_hash,
                "la imagen {name} cambió de bytes: {} != {}",
                found.1, expected_hash
            );
            assert!(found.2 > 0, "la imagen {name} no puede estar vacía");
        }

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lab_sample_images_are_regenerated_deterministically() {
        let first = corpus_dir("det-a");
        let second = corpus_dir("det-b");
        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&second);

        let a = ensure_lab_sample_images(&first);
        let b = ensure_lab_sample_images(&second);
        assert_eq!(a.len(), b.len());

        for (da, db) in a.iter().zip(b.iter()) {
            assert_eq!(da.device_id, db.device_id);
            let ha = crate::util::sha256_file(std::path::Path::new(&da.source_path)).unwrap();
            let hb = crate::util::sha256_file(std::path::Path::new(&db.source_path)).unwrap();
            assert_eq!(
                ha, hb,
                "la generación de {} no es determinista",
                da.device_id
            );
        }

        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&second);
    }
}
