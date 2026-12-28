//! Pure safe Rust NTFS `$MFT` direct scanner (WizTree-class <1–2s full-SSD analysis).
//!
//! Reads the NTFS Master File Table sequentially in 4 MiB chunks via `NativeNtfsVolumeReader`
//! and parses 1024-byte `FILE` records in parallel with `rayon`. Zero `unsafe` code, zero
//! panics, zero external processes.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use rayon::prelude::*;

use crate::models::StorageScanProgressEvent;
use crate::native_win32::NativeNtfsVolumeReader;

const FILE_SIGNATURE: &[u8; 4] = b"FILE";
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_FILE_NAME: u32 = 0x30;
const ATTR_DATA: u32 = 0x80;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const ATTR_END: u32 = 0xFFFF_FFFF;

const FLAG_IN_USE: u16 = 0x0001;
const FLAG_DIRECTORY: u16 = 0x0002;
const MFT_REF_MASK: u64 = 0x0000_FFFF_FFFF_FFFF;
pub const NTFS_ROOT_DIR_RECORD: u64 = 5;

const CHUNK_TARGET_BYTES: usize = 4 * 1024 * 1024; // 4 MiB sequential NVMe reads
const NTFS_USA_STRIDE: usize = 512; // NTFS always places USA markers every 512 bytes, even on 4Kn drives

#[derive(Debug, Clone)]
pub struct MftEntry {
    pub record_id: u64,
    pub parent_id: u64,
    pub name: String,
    pub is_dir: bool,
    pub is_reparse: bool,
    pub size_bytes: u64,
    pub modified_unix_secs: Option<i64>,
}

#[derive(Debug)]
pub struct MftScanOutput {
    pub entries: Vec<MftEntry>,
    pub canceled: bool,
}

enum ParsedRecord {
    Primary(MftEntry),
    Extension { base_record_id: u64, data_size: u64 },
}

fn read_u16_le(buf: &[u8], off: usize) -> Option<u16> {
    let slice = buf.get(off..off + 2)?;
    Some(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_u32_le(buf: &[u8], off: usize) -> Option<u32> {
    let slice = buf.get(off..off + 4)?;
    Some(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_u64_le(buf: &[u8], off: usize) -> Option<u64> {
    let slice = buf.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

fn windows_filetime_to_unix_secs(ft: u64) -> Option<i64> {
    const TICKS_PER_SEC: u64 = 10_000_000;
    const EPOCH_DIFF_SECS: u64 = 11_644_473_600;
    let secs = ft / TICKS_PER_SEC;
    if secs < EPOCH_DIFF_SECS {
        return None;
    }
    i64::try_from(secs - EPOCH_DIFF_SECS).ok()
}

/// Applies the NTFS Update Sequence Array (USA) fixups to a single MFT record buffer.
/// Returns `false` if the record header or 512-byte stride end markers are invalid.
fn apply_usa_fixup(record: &mut [u8]) -> bool {
    if record.len() < NTFS_USA_STRIDE || &record[0..4] != FILE_SIGNATURE {
        return false;
    }
    let Some(usa_offset) = read_u16_le(record, 4).map(usize::from) else {
        return false;
    };
    let Some(usa_count) = read_u16_le(record, 6).map(usize::from) else {
        return false;
    };
    if usa_count < 2 {
        return false;
    }
    let Some(usa_end) = usa_offset.checked_add(usa_count.saturating_mul(2)) else {
        return false;
    };
    if usa_end > record.len() {
        return false;
    }

    let usn0 = record[usa_offset];
    let usn1 = record[usa_offset + 1];

    for i in 1..usa_count {
        let sector_end = i.saturating_mul(NTFS_USA_STRIDE);
        if sector_end < 2 || sector_end > record.len() {
            break;
        }
        if record[sector_end - 2] != usn0 || record[sector_end - 1] != usn1 {
            return false;
        }
        let fix_pos = usa_offset + i * 2;
        record[sector_end - 2] = record[fix_pos];
        record[sector_end - 1] = record[fix_pos + 1];
    }

    true
}

/// Decodes an NTFS non-resident attribute data-run list into `(disk_byte_offset, byte_length)` pairs.
fn decode_data_runs(runlist: &[u8], bytes_per_cluster: u64) -> Vec<(u64, u64)> {
    let mut runs = Vec::new();
    let mut pos = 0usize;
    let mut current_lcn: i64 = 0;

    while pos < runlist.len() {
        let header = runlist[pos];
        if header == 0 {
            break;
        }
        pos += 1;

        let len_size = (header & 0x0F) as usize;
        let off_size = ((header >> 4) & 0x0F) as usize;
        if len_size == 0 || len_size > 8 || off_size > 8 {
            break;
        }
        if pos + len_size + off_size > runlist.len() {
            break;
        }

        // Unsigned little-endian cluster count
        let mut cluster_count: u64 = 0;
        for i in 0..len_size {
            cluster_count |= u64::from(runlist[pos + i]) << (i * 8);
        }
        pos += len_size;

        // Signed little-endian LCN delta (0 means sparse run — skip)
        if off_size == 0 {
            continue;
        }
        let mut delta_u64: u64 = 0;
        for i in 0..off_size {
            delta_u64 |= u64::from(runlist[pos + i]) << (i * 8);
        }
        if (runlist[pos + off_size - 1] & 0x80) != 0 && off_size < 8 {
            delta_u64 |= !0u64 << (off_size * 8);
        }
        pos += off_size;

        let lcn_delta = delta_u64 as i64;
        current_lcn = current_lcn.saturating_add(lcn_delta);
        if current_lcn < 0 || cluster_count == 0 {
            continue;
        }

        if let (Some(byte_off), Some(byte_len)) = (
            (current_lcn as u64).checked_mul(bytes_per_cluster),
            cluster_count.checked_mul(bytes_per_cluster),
        ) {
            runs.push((byte_off, byte_len));
        }
    }

    runs
}

fn parse_single_mft_record(record: &mut [u8], record_id: u64) -> Option<ParsedRecord> {
    if !apply_usa_fixup(record) {
        return None;
    }

    let flags = read_u16_le(record, 22)?;
    if (flags & FLAG_IN_USE) == 0 {
        return None;
    }

    let base_ref = read_u64_le(record, 32)? & MFT_REF_MASK;
    let first_attr = usize::from(read_u16_le(record, 20)?);
    if first_attr < 42 || first_attr >= record.len() {
        return None;
    }

    let is_dir = (flags & FLAG_DIRECTORY) != 0;
    let mut is_reparse = false;
    let mut best_name: Option<(u8, u64, String, Option<i64>)> = None; // (ns_priority, parent, name, mtime)
    let mut data_size: u64 = 0;
    let mut saw_unnamed_data = false;

    let mut off = first_attr;
    while off + 16 <= record.len() {
        let attr_type = read_u32_le(record, off)?;
        if attr_type == ATTR_END {
            break;
        }
        let attr_len = usize::try_from(read_u32_le(record, off + 4)?).ok()?;
        if attr_len < 16 || off + attr_len > record.len() {
            break;
        }
        let non_resident = record[off + 8];
        let name_len = record[off + 9];

        match attr_type {
            ATTR_FILE_NAME if base_ref == 0 && non_resident == 0 => {
                if let (Some(val_len), Some(val_off)) = (
                    read_u32_le(record, off + 16).map(|v| v as usize),
                    read_u16_le(record, off + 20).map(usize::from),
                ) {
                    let body_start = off + val_off;
                    if val_len >= 66 && body_start + 66 <= off + attr_len {
                        let parent_id = read_u64_le(record, body_start).unwrap_or(0) & MFT_REF_MASK;
                        let mtime_raw = read_u64_le(record, body_start + 16).unwrap_or(0);
                        let fname_len = usize::from(record[body_start + 64]);
                        let namespace = record[body_start + 65];
                        // Prefer Win32 (1) and Win32&DOS (3) over POSIX (0) and DOS 8.3 (2)
                        let priority: u8 = match namespace {
                            1 | 3 => 3,
                            0 => 2,
                            _ => 1,
                        };
                        let should_take = best_name
                            .as_ref()
                            .is_none_or(|(prev_prio, _, _, _)| priority > *prev_prio);

                        let name_bytes_end = body_start + 66 + fname_len * 2;
                        if should_take && fname_len > 0 && name_bytes_end <= off + attr_len {
                            let utf16: Vec<u16> = record[body_start + 66..name_bytes_end]
                                .as_chunks::<2>()
                                .0
                                .iter()
                                .map(|b| u16::from_le_bytes(*b))
                                .collect();
                            let name = String::from_utf16_lossy(&utf16);
                            let mtime = windows_filetime_to_unix_secs(mtime_raw);
                            best_name = Some((priority, parent_id, name, mtime));
                        }
                    }
                }
            }
            ATTR_DATA if name_len == 0 && !is_dir => {
                if non_resident == 0 {
                    if let Some(val_len) = read_u32_le(record, off + 16) {
                        if !saw_unnamed_data {
                            data_size = u64::from(val_len);
                            saw_unnamed_data = true;
                        }
                    }
                } else if off + 56 <= record.len() {
                    // Only count the primary extent (`lowest_vcn == 0`) so multi-extent
                    // attributes never double-count the file's real size.
                    let lowest_vcn = read_u64_le(record, off + 16).unwrap_or(1);
                    if lowest_vcn == 0 {
                        if let Some(real_size) = read_u64_le(record, off + 48) {
                            data_size = real_size;
                            saw_unnamed_data = true;
                        }
                    }
                }
            }
            ATTR_REPARSE_POINT => {
                is_reparse = true;
            }
            _ => {}
        }

        off += attr_len;
    }

    if base_ref != 0 {
        if saw_unnamed_data && data_size > 0 {
            return Some(ParsedRecord::Extension {
                base_record_id: base_ref,
                data_size,
            });
        }
        return None;
    }

    // Keep Root (5) and user records (>= 24); skip internal NTFS metafiles ($MFT, $LogFile, etc.)
    if record_id < 24 && record_id != NTFS_ROOT_DIR_RECORD {
        return None;
    }

    let (_, parent_id, name, modified_unix_secs) = best_name?;
    Some(ParsedRecord::Primary(MftEntry {
        record_id,
        parent_id,
        name,
        is_dir,
        is_reparse,
        size_bytes: if is_dir { 0 } else { data_size },
        modified_unix_secs,
    }))
}

/// Reads MFT Record 0 (`$MFT`) to extract all `(disk_offset, byte_len)` extents of the `$MFT`.
fn read_mft_runs(reader: &NativeNtfsVolumeReader) -> Result<Vec<(u64, u64)>, String> {
    let vd = reader.volume_data;
    let rec_size = vd.bytes_per_file_record as usize;
    let io_align = rec_size.max(vd.bytes_per_sector as usize);
    let mft0_offset = vd
        .mft_start_lcn
        .checked_mul(u64::from(vd.bytes_per_cluster))
        .ok_or_else(|| "MFT start offset overflow".to_string())?;

    // Raw volume `ReadFile` requires sector-aligned lengths (critical on 4Kn NVMe drives).
    let mut raw_buf = vec![0u8; io_align];
    let got = reader.read_at(mft0_offset, &mut raw_buf)?;
    if got < rec_size {
        return Err("Incomplete read of MFT record 0".to_string());
    }
    let rec0 = &mut raw_buf[..rec_size];
    if !apply_usa_fixup(rec0) {
        return Err("Invalid USA fixup on MFT record 0".to_string());
    }

    let first_attr = usize::from(
        read_u16_le(rec0, 20).ok_or_else(|| "Invalid first_attr_offset on MFT 0".to_string())?,
    );
    let mut off = first_attr;
    let mut runs = Vec::new();

    while off + 16 <= rec0.len() {
        let Some(attr_type) = read_u32_le(rec0, off) else {
            break;
        };
        if attr_type == ATTR_END {
            break;
        }
        let Some(attr_len) = read_u32_le(rec0, off + 4).map(|v| v as usize) else {
            break;
        };
        if attr_len < 16 || off + attr_len > rec0.len() {
            break;
        }
        if attr_type == ATTR_ATTRIBUTE_LIST {
            // Ultra-fragmented $MFT with external attribute list: gracefully fall back to jwalk.
            return Err(
                "Fragmented $MFT attribute list; falling back to directory walk".to_string(),
            );
        }
        if attr_type == ATTR_DATA && rec0[off + 8] == 1 && rec0[off + 9] == 0 {
            let runs_off = usize::from(
                read_u16_le(rec0, off + 32)
                    .ok_or_else(|| "Missing data_runs_offset on MFT 0".to_string())?,
            );
            if runs_off < attr_len {
                runs = decode_data_runs(
                    &rec0[off + runs_off..off + attr_len],
                    u64::from(vd.bytes_per_cluster),
                );
            }
            break;
        }
        off += attr_len;
    }

    if runs.is_empty() {
        return Err("No $MFT data runs found in record 0".to_string());
    }

    // Clamp runs to `mft_valid_data_length`
    let mut remaining = vd.mft_valid_data_length;
    let mut clamped = Vec::with_capacity(runs.len());
    for (disk_off, len) in runs {
        if remaining == 0 {
            break;
        }
        let take = len.min(remaining);
        clamped.push((disk_off, take));
        remaining -= take;
    }

    Ok(clamped)
}

/// Scans an entire NTFS drive (`C:`, `D:`, `E:`, etc.) directly via its `$MFT` at full
/// sequential SSD speed (~0.5–2 seconds on modern NVMe/SATA drives).
pub fn scan_ntfs_drive_mft<F>(
    drive_letter: char,
    cancel_flag: &AtomicBool,
    on_progress: &F,
) -> Result<MftScanOutput, String>
where
    F: Fn(StorageScanProgressEvent) + Sync + Send,
{
    let started = Instant::now();
    let reader = NativeNtfsVolumeReader::open(drive_letter)?;
    let vd = reader.volume_data;
    let rec_size = vd.bytes_per_file_record as usize;
    let io_align = rec_size.max(vd.bytes_per_sector as usize);
    let runs = read_mft_runs(&reader)?;

    let estimated_records = (vd.mft_valid_data_length / rec_size as u64) as usize;
    let mut entries: Vec<MftEntry> = Vec::with_capacity(estimated_records.min(1_200_000) / 2);
    let mut extensions: Vec<(u64, u64)> = Vec::new();

    // Ensure sequential read chunk is an exact multiple of both `rec_size` and `bytes_per_sector`
    let chunk_size = (CHUNK_TARGET_BYTES / io_align).max(1) * io_align;
    let mut buf = vec![0u8; chunk_size];

    let mut next_record_id: u64 = 0;
    let mut files_so_far: u64 = 0;
    let mut dirs_so_far: u64 = 0;
    let mut bytes_so_far: u64 = 0;
    let mut last_emit = Instant::now();
    let mut canceled = false;
    let root_label = format!("{}:\\", drive_letter.to_ascii_uppercase());

    for (run_disk_off, run_len) in runs {
        let mut run_pos: u64 = 0;
        while run_pos < run_len {
            if cancel_flag.load(Ordering::Relaxed) {
                canceled = true;
                break;
            }
            let to_read = ((run_len - run_pos) as usize).min(chunk_size);
            let aligned_read = (to_read / io_align) * io_align;
            if aligned_read == 0 {
                break;
            }

            let got = reader.read_at(run_disk_off + run_pos, &mut buf[..aligned_read])?;
            let valid_bytes = (got / rec_size) * rec_size;
            if valid_bytes == 0 {
                break;
            }

            let base_rec_id = next_record_id;
            let parsed_batch: Vec<ParsedRecord> = buf[..valid_bytes]
                .par_chunks_mut(rec_size)
                .enumerate()
                .filter_map(|(idx, rec_slice)| {
                    parse_single_mft_record(rec_slice, base_rec_id + idx as u64)
                })
                .collect();

            for item in parsed_batch {
                match item {
                    ParsedRecord::Primary(e) => {
                        if e.is_dir {
                            dirs_so_far += 1;
                        } else {
                            files_so_far += 1;
                            bytes_so_far = bytes_so_far.saturating_add(e.size_bytes);
                        }
                        entries.push(e);
                    }
                    ParsedRecord::Extension {
                        base_record_id,
                        data_size,
                    } => {
                        extensions.push((base_record_id, data_size));
                    }
                }
            }

            next_record_id += (valid_bytes / rec_size) as u64;
            run_pos += valid_bytes as u64;

            if last_emit.elapsed() >= Duration::from_millis(80) {
                last_emit = Instant::now();
                on_progress(StorageScanProgressEvent {
                    files_scanned: files_so_far,
                    dirs_scanned: dirs_so_far,
                    bytes_scanned: bytes_so_far,
                    current_path: format!("{root_label} ($MFT)"),
                    elapsed_ms: started.elapsed().as_millis() as u64,
                });
            }
        }
        if canceled {
            break;
        }
    }

    // Merge extension-record `$DATA` sizes into their base records (O(N) lookup)
    if !extensions.is_empty() {
        let mut idx_by_id = std::collections::HashMap::with_capacity(entries.len());
        for (idx, e) in entries.iter().enumerate() {
            idx_by_id.insert(e.record_id, idx);
        }
        for (base_id, size) in extensions {
            if let Some(&idx) = idx_by_id.get(&base_id) {
                if !entries[idx].is_dir && entries[idx].size_bytes == 0 {
                    entries[idx].size_bytes = size;
                }
            }
        }
    }

    Ok(MftScanOutput { entries, canceled })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_ntfs_data_runs_including_negative_lcn_deltas() {
        // Run 1: header 0x21 (len=1 byte -> 4 clusters, off=2 bytes -> +0x0100 = 256)
        // Run 2: header 0x11 (len=1 byte -> 2 clusters, off=1 byte -> -16 = 0xF0 => LCN 240)
        // Terminator: 0x00
        let raw = [0x21u8, 0x04, 0x00, 0x01, 0x11, 0x02, 0xF0, 0x00];
        let runs = decode_data_runs(&raw, 4096);
        assert_eq!(runs.len(), 2);
        assert_eq!(runs[0], (256 * 4096, 4 * 4096));
        assert_eq!(runs[1], (240 * 4096, 2 * 4096));
    }

    #[test]
    fn applies_usa_fixup_and_rejects_corrupt_sector_marker() {
        let mut rec = vec![0u8; 1024];
        rec[0..4].copy_from_slice(FILE_SIGNATURE);
        rec[4..6].copy_from_slice(&48u16.to_le_bytes()); // usa_offset = 48
        rec[6..8].copy_from_slice(&3u16.to_le_bytes()); // usa_count = 3 (usn + 2 sectors)
                                                        // USN = 0x1234
        rec[48..50].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[50..52].copy_from_slice(&0xAABBu16.to_le_bytes()); // original sector 0 tail
        rec[52..54].copy_from_slice(&0xCCDDu16.to_le_bytes()); // original sector 1 tail
                                                               // Sector tails contain USN
        rec[510..512].copy_from_slice(&0x1234u16.to_le_bytes());
        rec[1022..1024].copy_from_slice(&0x1234u16.to_le_bytes());

        assert!(apply_usa_fixup(&mut rec));
        assert_eq!(&rec[510..512], &0xAABBu16.to_le_bytes());
        assert_eq!(&rec[1022..1024], &0xCCDDu16.to_le_bytes());

        // Corrupt USN must be rejected cleanly without panic
        rec[510..512].copy_from_slice(&0x9999u16.to_le_bytes());
        assert!(!apply_usa_fixup(&mut rec));
    }

    #[test]
    fn converts_windows_filetime_accurately() {
        // 2026-01-01T00:00:00Z = unix 1767225600
        let unix = 1_767_225_600u64;
        let ft = (unix + 11_644_473_600) * 10_000_000;
        assert_eq!(windows_filetime_to_unix_secs(ft), Some(unix as i64));
        assert_eq!(windows_filetime_to_unix_secs(0), None);
    }
}
