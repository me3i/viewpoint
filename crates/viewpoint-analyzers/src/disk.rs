//! Read-only disk and filesystem image analyzers:
//! - ISO9660 (ECMA-119) — bounded pure-Rust walker
//! - FAT12/16/32 — via `fatfs`
//! - NTFS (MFT/directory walk + Alternate Data Stream extraction) — via `ntfs`
//! - VHD (legacy Virtual PC Fixed/Dynamic) — via `vhd`
//! - Raw MBR disk images (partition table + embedded FAT/NTFS/ISO walk)

use std::collections::HashSet;
use std::io::{Cursor, Read, Seek, SeekFrom};

use ntfs::NtfsReadSeek;

use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, ExtractedArtifact,
    FindingDraft, MetadataEntry, Severity, TransformationStep, UnresolvedDraft,
};

const MAX_FS_FILES: usize = 200;
const MAX_FS_DEPTH: usize = 16;
const MAX_FS_FILE_BYTES: usize = 128 * 1024 * 1024;
const MAX_FS_TOTAL_BYTES: usize = 512 * 1024 * 1024;
const MAX_VHD_UNPACKED_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Default)]
struct ExtractBudget {
    files: usize,
    total_bytes: usize,
    limit_hit: bool,
}

impl ExtractBudget {
    fn can_take_more_files(&self) -> bool {
        self.files < MAX_FS_FILES && self.total_bytes < MAX_FS_TOTAL_BYTES
    }

    fn record(&mut self, len: usize) {
        self.files += 1;
        self.total_bytes = self.total_bytes.saturating_add(len);
    }
}

fn sanitize_fs_path(path: &str) -> String {
    path.trim_start_matches('/')
        .replace("..", "_")
        .replace('\0', "_")
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> (Vec<u8>, bool) {
    let mut buf = Vec::new();
    let mut truncated = false;
    let mut chunk = [0u8; 8192];
    loop {
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let remaining = max_bytes.saturating_sub(buf.len());
                if remaining == 0 {
                    truncated = true;
                    break;
                }
                let take = n.min(remaining);
                buf.extend_from_slice(&chunk[..take]);
                if take < n {
                    truncated = true;
                    break;
                }
            }
            Err(_) => break,
        }
    }
    (buf, truncated)
}

// ============================================================================
// 1. ISO9660 (ECMA-119)
// ============================================================================

/// Read-only ISO9660 (ECMA-119) filesystem analyzer.
pub struct Iso9660Analyzer;

impl Analyzer for Iso9660Analyzer {
    fn name(&self) -> &'static str {
        "iso9660"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "iso9660"
            || (ctx.data.len() >= 32_768 + 7 && &ctx.data[32_768..32_768 + 7] == b"\x01CD001\x01")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        walk_iso9660(ctx.data, "iso9660")
    }
}

fn walk_iso9660(data: &[u8], prefix: &str) -> AnalyzerOutput {
    let mut out = AnalyzerOutput::default();
    if data.len() < 32_768 + 2048 {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "Truncated ISO9660 image ({} bytes; PVD requires at least 34816 bytes)",
                data.len()
            ),
            offset: Some(0),
            limit_hit: false,
        });
        return out;
    }

    let pvd = &data[32_768..32_768 + 2048];
    if pvd[0] != 0x01 || &pvd[1..6] != b"CD001" || pvd[6] != 0x01 {
        out.unresolved.push(UnresolvedDraft {
            reason: "Invalid ISO9660 primary volume descriptor signature".to_string(),
            offset: Some(32_768),
            limit_hit: false,
        });
        return out;
    }

    let system_id = std::str::from_utf8(&pvd[8..40])
        .unwrap_or("")
        .trim()
        .to_string();
    let volume_id = std::str::from_utf8(&pvd[40..72])
        .unwrap_or("")
        .trim()
        .to_string();
    let vol_space_blocks = u32::from_le_bytes([pvd[80], pvd[81], pvd[82], pvd[83]]);
    let block_size = u16::from_le_bytes([pvd[128], pvd[129]]) as usize;
    if !matches!(block_size, 512 | 1024 | 2048 | 4096) {
        out.unresolved.push(UnresolvedDraft {
            reason: format!("Invalid ISO9660 logical block size ({block_size})"),
            offset: Some(32_768 + 128),
            limit_hit: false,
        });
        return out;
    }

    out.metadata.push(MetadataEntry {
        group: "iso9660".to_string(),
        key: "volume_id".to_string(),
        value: volume_id,
        offset: Some(32_768 + 40),
    });
    if !system_id.is_empty() {
        out.metadata.push(MetadataEntry {
            group: "iso9660".to_string(),
            key: "system_id".to_string(),
            value: system_id,
            offset: Some(32_768 + 8),
        });
    }
    out.metadata.push(MetadataEntry {
        group: "iso9660".to_string(),
        key: "block_size".to_string(),
        value: block_size.to_string(),
        offset: Some(32_768 + 128),
    });
    out.metadata.push(MetadataEntry {
        group: "iso9660".to_string(),
        key: "volume_blocks".to_string(),
        value: vol_space_blocks.to_string(),
        offset: Some(32_768 + 80),
    });

    // Root directory record is 34 bytes starting at PVD offset 156.
    let root_rec = &pvd[156..190];
    let root_lba =
        u32::from_le_bytes([root_rec[2], root_rec[3], root_rec[4], root_rec[5]]) as usize;
    let root_len =
        u32::from_le_bytes([root_rec[10], root_rec[11], root_rec[12], root_rec[13]]) as usize;

    let mut stack: Vec<(usize, usize, String, usize)> =
        vec![(root_lba, root_len, String::new(), 0)];
    let mut visited_dirs: HashSet<usize> = HashSet::new();
    let mut budget = ExtractBudget::default();

    while let Some((dir_lba, dir_len, dir_path, depth)) = stack.pop() {
        if depth > MAX_FS_DEPTH {
            budget.limit_hit = true;
            continue;
        }
        if !visited_dirs.insert(dir_lba) {
            continue;
        }
        let Some(dir_start) = dir_lba.checked_mul(block_size) else {
            continue;
        };
        let capped_len = dir_len.min(4 * 1024 * 1024);
        let Some(dir_end) = dir_start.checked_add(capped_len) else {
            continue;
        };
        let Some(dir_slice) = data.get(dir_start..dir_end.min(data.len())) else {
            continue;
        };

        let mut pos = 0usize;
        while pos < dir_slice.len() {
            let rec_len = dir_slice[pos] as usize;
            if rec_len == 0 {
                // Advance to next logical block boundary.
                let next_block = (pos / block_size + 1) * block_size;
                if next_block <= pos || next_block >= dir_slice.len() {
                    break;
                }
                pos = next_block;
                continue;
            }
            if rec_len < 34 || pos + rec_len > dir_slice.len() {
                break;
            }
            let rec = &dir_slice[pos..pos + rec_len];
            pos += rec_len;

            let extent_lba = u32::from_le_bytes([rec[2], rec[3], rec[4], rec[5]]) as usize;
            let data_len = u32::from_le_bytes([rec[10], rec[11], rec[12], rec[13]]) as usize;
            let flags = rec[25];
            let id_len = rec[32] as usize;
            if 33 + id_len > rec.len() || id_len == 0 {
                continue;
            }
            let raw_id = &rec[33..33 + id_len];
            // Skip '.' (0x00) and '..' (0x01)
            if raw_id == [0x00] || raw_id == [0x01] {
                continue;
            }
            let name_raw = String::from_utf8_lossy(raw_id);
            let name = name_raw.split(';').next().unwrap_or(&name_raw).trim();
            if name.is_empty() {
                continue;
            }
            let rel_path = if dir_path.is_empty() {
                sanitize_fs_path(name)
            } else {
                sanitize_fs_path(&format!("{dir_path}/{name}"))
            };

            let is_dir = (flags & 0x02) != 0;
            if is_dir {
                stack.push((extent_lba, data_len, rel_path, depth + 1));
            } else {
                if !budget.can_take_more_files() {
                    budget.limit_hit = true;
                    break;
                }
                let Some(f_start) = extent_lba.checked_mul(block_size) else {
                    continue;
                };
                let take = data_len
                    .min(MAX_FS_FILE_BYTES)
                    .min(MAX_FS_TOTAL_BYTES.saturating_sub(budget.total_bytes));
                let Some(f_end) = f_start.checked_add(take) else {
                    continue;
                };
                let Some(file_bytes) = data.get(f_start..f_end.min(data.len())) else {
                    continue;
                };
                if take < data_len {
                    budget.limit_hit = true;
                }
                budget.record(file_bytes.len());
                out.extracted.push(ExtractedArtifact {
                    name: format!("{prefix}:{rel_path}"),
                    data: file_bytes.to_vec(),
                    step: TransformationStep {
                        method: "iso9660_extract".to_string(),
                        detail: format!("ISO9660 entry /{rel_path}"),
                        offset: Some(f_start as u64),
                        length: Some(file_bytes.len() as u64),
                    },
                    is_decode_step: false,
                });
            }
        }
    }

    out.metadata.push(MetadataEntry {
        group: "iso9660".to_string(),
        key: "files_extracted".to_string(),
        value: budget.files.to_string(),
        offset: None,
    });
    if budget.limit_hit {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "ISO9660 extraction hit safety bound (files={}/{MAX_FS_FILES}, bytes={}/{MAX_FS_TOTAL_BYTES}, max_depth={MAX_FS_DEPTH})",
                budget.files, budget.total_bytes
            ),
            offset: None,
            limit_hit: true,
        });
    }
    out
}

// ============================================================================
// 2. FAT12 / FAT16 / FAT32
// ============================================================================

/// Read-only FAT12/16/32 filesystem analyzer powered by `fatfs`.
pub struct FatAnalyzer;

impl Analyzer for FatAnalyzer {
    fn name(&self) -> &'static str {
        "fat"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "fat"
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        walk_fat(ctx.data, "fat")
    }
}

fn walk_fat(data: &[u8], prefix: &str) -> AnalyzerOutput {
    let mut out = AnalyzerOutput::default();
    if data.len() < 512 {
        out.unresolved.push(UnresolvedDraft {
            reason: format!("Truncated FAT image ({} bytes)", data.len()),
            offset: Some(0),
            limit_hit: false,
        });
        return out;
    }

    let cursor = Cursor::new(data.to_vec());
    let fs = match fatfs::FileSystem::new(cursor, fatfs::FsOptions::new()) {
        Ok(fs) => fs,
        Err(err) => {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Failed to mount FAT filesystem read-only: {err}"),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }
    };

    let fat_type = format!("{:?}", fs.fat_type());
    out.metadata.push(MetadataEntry {
        group: "fat".to_string(),
        key: "fat_type".to_string(),
        value: fat_type.clone(),
        offset: Some(0),
    });
    out.metadata.push(MetadataEntry {
        group: "fat".to_string(),
        key: "volume_label".to_string(),
        value: fs.volume_label(),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "fat".to_string(),
        key: "volume_id".to_string(),
        value: format!("{:08X}", fs.volume_id()),
        offset: None,
    });
    out.metadata.push(MetadataEntry {
        group: "fat".to_string(),
        key: "cluster_size".to_string(),
        value: fs.cluster_size().to_string(),
        offset: None,
    });

    let mut budget = ExtractBudget::default();
    walk_fat_dir(
        &fs.root_dir(),
        "",
        0,
        prefix,
        &mut budget,
        &mut out.extracted,
    );

    out.metadata.push(MetadataEntry {
        group: "fat".to_string(),
        key: "files_extracted".to_string(),
        value: budget.files.to_string(),
        offset: None,
    });
    if budget.limit_hit {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "FAT extraction hit safety bound (files={}/{MAX_FS_FILES}, bytes={}/{MAX_FS_TOTAL_BYTES}, max_depth={MAX_FS_DEPTH})",
                budget.files, budget.total_bytes
            ),
            offset: None,
            limit_hit: true,
        });
    }
    out
}

fn walk_fat_dir<T: fatfs::ReadWriteSeek>(
    dir: &fatfs::Dir<'_, T>,
    rel_prefix: &str,
    depth: usize,
    tag: &str,
    budget: &mut ExtractBudget,
    extracted: &mut Vec<ExtractedArtifact>,
) {
    if depth > MAX_FS_DEPTH {
        budget.limit_hit = true;
        return;
    }
    for entry_res in dir.iter() {
        if !budget.can_take_more_files() {
            budget.limit_hit = true;
            return;
        }
        let Ok(entry) = entry_res else {
            continue;
        };
        let name = entry.file_name();
        if name == "." || name == ".." {
            continue;
        }
        let rel_path = if rel_prefix.is_empty() {
            sanitize_fs_path(&name)
        } else {
            sanitize_fs_path(&format!("{rel_prefix}/{name}"))
        };
        if entry.is_dir() {
            walk_fat_dir(
                &entry.to_dir(),
                &rel_path,
                depth + 1,
                tag,
                budget,
                extracted,
            );
        } else if entry.is_file() {
            let cap = MAX_FS_FILE_BYTES.min(MAX_FS_TOTAL_BYTES.saturating_sub(budget.total_bytes));
            let (bytes, truncated) = read_bounded(entry.to_file(), cap);
            if truncated {
                budget.limit_hit = true;
            }
            budget.record(bytes.len());
            extracted.push(ExtractedArtifact {
                name: format!("{tag}:{rel_path}"),
                data: bytes,
                step: TransformationStep {
                    method: "fat_extract".to_string(),
                    detail: format!("FAT entry /{rel_path}"),
                    offset: None,
                    length: Some(extracted.last().map_or(0, |a| a.data.len() as u64)),
                },
                is_decode_step: false,
            });
            // Fix length cleanly
            if let Some(last) = extracted.last_mut() {
                last.step.length = Some(last.data.len() as u64);
            }
        }
    }
}

// ============================================================================
// 3. NTFS (MFT/directory walk + Alternate Data Streams)
// ============================================================================

/// Read-only NTFS filesystem analyzer powered by `ntfs`.
/// Walks directories and extracts regular files plus named Alternate Data Streams (ADS).
pub struct NtfsAnalyzer;

impl Analyzer for NtfsAnalyzer {
    fn name(&self) -> &'static str {
        "ntfs"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "ntfs"
            || (ctx.data.len() >= 512 && &ctx.data[3..11] == b"NTFS    ")
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        walk_ntfs(ctx.data, "ntfs")
    }
}

fn walk_ntfs(data: &[u8], prefix: &str) -> AnalyzerOutput {
    let mut out = AnalyzerOutput::default();
    if data.len() < 512 {
        out.unresolved.push(UnresolvedDraft {
            reason: format!("Truncated NTFS image ({} bytes)", data.len()),
            offset: Some(0),
            limit_hit: false,
        });
        return out;
    }

    let mut cursor = Cursor::new(data);
    let mut fs = match ntfs::Ntfs::new(&mut cursor) {
        Ok(fs) => fs,
        Err(err) => {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Failed to parse NTFS volume: {err}"),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }
    };
    let _ = fs.read_upcase_table(&mut cursor);

    out.metadata.push(MetadataEntry {
        group: "ntfs".to_string(),
        key: "sector_size".to_string(),
        value: fs.sector_size().to_string(),
        offset: Some(11),
    });
    out.metadata.push(MetadataEntry {
        group: "ntfs".to_string(),
        key: "cluster_size".to_string(),
        value: fs.cluster_size().to_string(),
        offset: Some(13),
    });
    out.metadata.push(MetadataEntry {
        group: "ntfs".to_string(),
        key: "serial_number".to_string(),
        value: format!("{:016X}", fs.serial_number()),
        offset: Some(72),
    });
    if let Some(Ok(vname)) = fs.volume_name(&mut cursor)
        && let Ok(name_str) = vname.name().to_string()
    {
        out.metadata.push(MetadataEntry {
            group: "ntfs".to_string(),
            key: "volume_name".to_string(),
            value: name_str,
            offset: None,
        });
    }

    let root = match fs.root_directory(&mut cursor) {
        Ok(r) => r,
        Err(err) => {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Failed to open NTFS root directory: {err}"),
                offset: None,
                limit_hit: false,
            });
            return out;
        }
    };

    let mut stack: Vec<(u64, String, usize)> = vec![(root.file_record_number(), String::new(), 0)];
    let mut visited: HashSet<u64> = HashSet::new();
    let mut budget = ExtractBudget::default();
    let mut ads_count = 0usize;

    while let Some((rec_num, dir_path, depth)) = stack.pop() {
        if depth > MAX_FS_DEPTH {
            budget.limit_hit = true;
            continue;
        }
        if !visited.insert(rec_num) {
            continue;
        }
        let Ok(file) = fs.file(&mut cursor, rec_num) else {
            continue;
        };
        let Ok(index) = file.directory_index(&mut cursor) else {
            continue;
        };
        let mut iter = index.entries();
        while let Some(Ok(entry)) = iter.next(&mut cursor) {
            if !budget.can_take_more_files() {
                budget.limit_hit = true;
                break;
            }
            let Ok(fname_attr) = entry.key().transpose() else {
                continue;
            };
            let Some(fname_attr) = fname_attr else {
                continue;
            };
            if fname_attr.namespace() == ntfs::structured_values::NtfsFileNamespace::Dos {
                continue;
            }
            let Ok(name) = fname_attr.name().to_string() else {
                continue;
            };
            if name == "." || name.starts_with('$') {
                continue;
            }
            let child_rec = entry.file_reference().file_record_number();
            let rel_path = if dir_path.is_empty() {
                sanitize_fs_path(&name)
            } else {
                sanitize_fs_path(&format!("{dir_path}/{name}"))
            };

            let Ok(child_file) = fs.file(&mut cursor, child_rec) else {
                continue;
            };
            if child_file.is_directory() {
                stack.push((child_rec, rel_path, depth + 1));
                continue;
            }

            // Extract unnamed $DATA and all named Alternate Data Streams (ADS).
            let mut attrs = child_file.attributes();
            while let Some(Ok(attr_item)) = attrs.next(&mut cursor) {
                if !budget.can_take_more_files() {
                    budget.limit_hit = true;
                    break;
                }
                let Ok(attr) = attr_item.to_attribute() else {
                    continue;
                };
                if !matches!(attr.ty(), Ok(ntfs::NtfsAttributeType::Data)) {
                    continue;
                }
                let stream_name = attr
                    .name()
                    .ok()
                    .and_then(|n| n.to_string().ok())
                    .unwrap_or_default();
                let is_ads = !stream_name.is_empty();
                let Ok(mut val) = attr.value(&mut cursor) else {
                    continue;
                };
                let cap =
                    MAX_FS_FILE_BYTES.min(MAX_FS_TOTAL_BYTES.saturating_sub(budget.total_bytes));
                let mut buf = Vec::new();
                let mut tmp = [0u8; 8192];
                let mut truncated = false;
                loop {
                    match val.read(&mut cursor, &mut tmp) {
                        Ok(0) => break,
                        Ok(n) => {
                            let rem = cap.saturating_sub(buf.len());
                            if rem == 0 {
                                truncated = true;
                                break;
                            }
                            let take = n.min(rem);
                            buf.extend_from_slice(&tmp[..take]);
                            if take < n {
                                truncated = true;
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if truncated {
                    budget.limit_hit = true;
                }
                let out_name = if is_ads {
                    ads_count += 1;
                    out.findings.push(FindingDraft {
                        title: format!("NTFS Alternate Data Stream: {rel_path}:{stream_name}"),
                        category: "filesystem_ntfs".to_string(),
                        severity: Severity::Medium,
                        confidence: Confidence::Confirmed,
                        status: EvidenceStatus::Confirmed,
                        description: format!(
                            "Extracted NTFS Alternate Data Stream '{stream_name}' ({} bytes) attached to /{rel_path} (MFT record {child_rec}).",
                            buf.len()
                        ),
                        evidence: format!("MFT#{child_rec} {rel_path}:{stream_name} ({} bytes)", buf.len()),
                        offset: None,
                        extraction_hint: None,
                    });
                    format!("{prefix}:{rel_path}:{stream_name}")
                } else {
                    format!("{prefix}:{rel_path}")
                };
                let len = buf.len() as u64;
                budget.record(buf.len());
                out.extracted.push(ExtractedArtifact {
                    name: out_name,
                    data: buf,
                    step: TransformationStep {
                        method: if is_ads {
                            "ntfs_ads_extract".to_string()
                        } else {
                            "ntfs_extract".to_string()
                        },
                        detail: if is_ads {
                            format!("NTFS ADS /{rel_path}:{stream_name} (MFT #{child_rec})")
                        } else {
                            format!("NTFS file /{rel_path} (MFT #{child_rec})")
                        },
                        offset: None,
                        length: Some(len),
                    },
                    is_decode_step: false,
                });
            }
        }
    }

    out.metadata.push(MetadataEntry {
        group: "ntfs".to_string(),
        key: "files_extracted".to_string(),
        value: budget.files.to_string(),
        offset: None,
    });
    if ads_count > 0 {
        out.metadata.push(MetadataEntry {
            group: "ntfs".to_string(),
            key: "ads_streams".to_string(),
            value: ads_count.to_string(),
            offset: None,
        });
    }
    if budget.limit_hit {
        out.unresolved.push(UnresolvedDraft {
            reason: format!(
                "NTFS extraction hit safety bound (files={}/{MAX_FS_FILES}, bytes={}/{MAX_FS_TOTAL_BYTES}, max_depth={MAX_FS_DEPTH})",
                budget.files, budget.total_bytes
            ),
            offset: None,
            limit_hit: true,
        });
    }
    out
}

// ============================================================================
// 4. VHD Virtual Disk Image
// ============================================================================

/// Read-only legacy VHD (Fixed/Dynamic) disk container analyzer powered by `vhd`.
pub struct VhdAnalyzer;

impl Analyzer for VhdAnalyzer {
    fn name(&self) -> &'static str {
        "vhd"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "vhd"
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        if ctx.data.len() < 512 {
            out.unresolved.push(UnresolvedDraft {
                reason: format!("Truncated VHD image ({} bytes)", ctx.data.len()),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        let mut reader = match vhd::VhdReader::open_reader(Box::new(Cursor::new(ctx.data.to_vec())))
        {
            Ok(r) => r,
            Err(err) => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Failed to open VHD image: {err}"),
                    offset: Some(0),
                    limit_hit: false,
                });
                return out;
            }
        };

        let vsize = reader.virtual_disk_size();
        out.metadata.push(MetadataEntry {
            group: "vhd".to_string(),
            key: "virtual_disk_size".to_string(),
            value: vsize.to_string(),
            offset: None,
        });
        if vsize > MAX_VHD_UNPACKED_BYTES {
            out.unresolved.push(UnresolvedDraft {
                reason: format!(
                    "VHD virtual disk size ({vsize} bytes) exceeds safety cap ({MAX_VHD_UNPACKED_BYTES} bytes)"
                ),
                offset: None,
                limit_hit: true,
            });
            return out;
        }

        let mut raw = vec![0u8; vsize as usize];
        if reader.seek(SeekFrom::Start(0)).is_err() || reader.read_exact(&mut raw).is_err() {
            out.unresolved.push(UnresolvedDraft {
                reason: "Failed to read VHD virtual sector stream".to_string(),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }

        let inner = probe_raw_disk(&raw, "vhd");
        out.metadata.extend(inner.metadata);
        out.findings.extend(inner.findings);
        out.extracted.extend(inner.extracted);
        out.unresolved.extend(inner.unresolved);
        out
    }
}

// ============================================================================
// 5. Raw MBR Disk Image
// ============================================================================

/// Read-only raw MBR disk image analyzer. Walks valid FAT/NTFS/ISO partitions.
pub struct MbrAnalyzer;

impl Analyzer for MbrAnalyzer {
    fn name(&self) -> &'static str {
        "mbr"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.identification.primary.id == "mbr_disk"
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        probe_raw_disk(ctx.data, "mbr")
    }
}

fn probe_raw_disk(data: &[u8], tag: &str) -> AnalyzerOutput {
    let mut out = AnalyzerOutput::default();
    if data.len() >= 32_768 + 7 && &data[32_768..32_768 + 7] == b"\x01CD001\x01" {
        return walk_iso9660(data, tag);
    }
    if data.len() >= 512 && &data[3..11] == b"NTFS    " {
        return walk_ntfs(data, tag);
    }
    if data.len() >= 512
        && data[510] == 0x55
        && data[511] == 0xAA
        && (matches!(&data[54..62], b"FAT12   " | b"FAT16   " | b"FAT     ")
            || &data[82..90] == b"FAT32   ")
    {
        return walk_fat(data, tag);
    }
    if data.len() < 512 || data[510] != 0x55 || data[511] != 0xAA {
        out.unresolved.push(UnresolvedDraft {
            reason: "No supported MBR or filesystem signature found inside disk image".to_string(),
            offset: Some(0),
            limit_hit: false,
        });
        return out;
    }

    let mut found_parts = 0usize;
    for i in 0..4 {
        let e = &data[446 + i * 16..446 + (i + 1) * 16];
        let ptype = e[4];
        let lba_start = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as usize;
        let sectors = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as usize;
        if ptype == 0 || sectors == 0 {
            continue;
        }
        let Some(byte_off) = lba_start.checked_mul(512) else {
            continue;
        };
        let Some(byte_len) = sectors.checked_mul(512) else {
            continue;
        };
        let Some(part_end) = byte_off.checked_add(byte_len) else {
            continue;
        };
        if byte_off >= data.len() {
            continue;
        }
        let slice = &data[byte_off..part_end.min(data.len())];
        found_parts += 1;
        out.metadata.push(MetadataEntry {
            group: "mbr".to_string(),
            key: format!("partition_{}", i + 1),
            value: format!(
                "type=0x{ptype:02X}, lba_start={lba_start}, sectors={sectors}, bytes={}",
                slice.len()
            ),
            offset: Some((446 + i * 16) as u64),
        });

        let sub_tag = format!("{tag}_p{}", i + 1);
        let sub_out = if slice.len() >= 512 && &slice[3..11] == b"NTFS    " {
            walk_ntfs(slice, &sub_tag)
        } else if slice.len() >= 512
            && slice[510] == 0x55
            && slice[511] == 0xAA
            && (matches!(&slice[54..62], b"FAT12   " | b"FAT16   " | b"FAT     ")
                || &slice[82..90] == b"FAT32   ")
        {
            walk_fat(slice, &sub_tag)
        } else {
            continue;
        };
        out.metadata.extend(sub_out.metadata);
        out.findings.extend(sub_out.findings);
        out.extracted.extend(sub_out.extracted);
        out.unresolved.extend(sub_out.unresolved);
    }

    if found_parts == 0 {
        out.unresolved.push(UnresolvedDraft {
            reason: "MBR has no valid partition entries".to_string(),
            offset: Some(446),
            limit_hit: false,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn ctx<'a>(
        name: &'a str,
        data: &'a [u8],
        id: &'a ArtifactId,
        ident: &'a viewpoint_core::Identification,
        limits: &'a Limits,
    ) -> AnalyzerContext<'a> {
        AnalyzerContext {
            id,
            name,
            data,
            identification: ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits,
        }
    }

    #[test]
    fn fat_roundtrip_via_fatfs_formatter() {
        let mut raw = vec![0u8; 2 * 1024 * 1024]; // 2 MiB
        {
            let mut cur = Cursor::new(&mut raw[..]);
            fatfs::format_volume(&mut cur, fatfs::FormatVolumeOptions::new()).unwrap();
            let fs = fatfs::FileSystem::new(cur, fatfs::FsOptions::new()).unwrap();
            let root = fs.root_dir();
            let mut f = root.create_file("hello.txt").unwrap();
            f.write_all(b"flag{fat_test_123}").unwrap();
            let sub = root.create_dir("docs").unwrap();
            let mut f2 = sub.create_file("readme.txt").unwrap();
            f2.write_all(b"clean readme").unwrap();
        }

        let id = ArtifactId("d1".to_string());
        let ident = identify(&raw, "usb.img");
        assert_eq!(ident.primary.id, "fat");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = FatAnalyzer.analyze(&ctx("usb.img", &raw, &id, &ident, &limits));
        assert!(out.unresolved.is_empty());
        assert_eq!(out.extracted.len(), 2);
        assert!(
            out.extracted
                .iter()
                .any(|a| a.data == b"flag{fat_test_123}")
        );
        assert!(out.extracted.iter().any(|a| a.data == b"clean readme"));
    }

    #[test]
    fn iso9660_minimal_valid_image_extracts_file() {
        let block = 2048usize;
        let mut iso = vec![0u8; block * 20];
        // PVD at sector 16
        let pvd = &mut iso[16 * block..17 * block];
        pvd[0] = 0x01;
        pvd[1..6].copy_from_slice(b"CD001");
        pvd[6] = 0x01;
        pvd[8..13].copy_from_slice(b"LINUX");
        pvd[40..49].copy_from_slice(b"TEST_DISC");
        pvd[80..84].copy_from_slice(&20u32.to_le_bytes());
        pvd[128..130].copy_from_slice(&(block as u16).to_le_bytes());
        // Root dir record at PVD[156..190]
        pvd[156] = 34;
        pvd[158..162].copy_from_slice(&17u32.to_le_bytes());
        pvd[166..170].copy_from_slice(&(block as u32).to_le_bytes());
        pvd[181] = 0x02; // directory
        pvd[188] = 1;
        pvd[189] = 0x00;

        // File content at sector 18
        let payload = b"hello from iso9660";
        iso[18 * block..18 * block + payload.len()].copy_from_slice(payload);

        // Root dir entry at sector 17
        let dir = &mut iso[17 * block..18 * block];
        let name = b"SECRET.TXT;1";
        let rec_len = 33 + name.len() + (name.len() % 2 == 0) as usize;
        dir[0] = rec_len as u8;
        dir[2..6].copy_from_slice(&18u32.to_le_bytes());
        dir[10..14].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        dir[25] = 0x00; // regular file
        dir[32] = name.len() as u8;
        dir[33..33 + name.len()].copy_from_slice(name);

        let id = ArtifactId("i1".to_string());
        let ident = identify(&iso, "disc.iso");
        assert_eq!(ident.primary.id, "iso9660");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = Iso9660Analyzer.analyze(&ctx("disc.iso", &iso, &id, &ident, &limits));
        assert!(out.unresolved.is_empty());
        assert_eq!(out.extracted.len(), 1);
        assert_eq!(out.extracted[0].name, "iso9660:SECRET.TXT");
        assert_eq!(out.extracted[0].data, payload);
    }

    #[test]
    fn empty_and_truncated_disk_images_are_safe() {
        let id = ArtifactId("x".to_string());
        let limits = Limits::for_mode(InvestigationMode::Deep);
        for data in [&[][..], b"conectix", b"\x01CD001\x01", &[0x55u8, 0xAA][..]] {
            let ident = identify(data, "bad.img");
            let _ = Iso9660Analyzer.analyze(&ctx("bad.iso", data, &id, &ident, &limits));
            let _ = FatAnalyzer.analyze(&ctx("bad.img", data, &id, &ident, &limits));
            let _ = NtfsAnalyzer.analyze(&ctx("bad.ntfs", data, &id, &ident, &limits));
            let _ = VhdAnalyzer.analyze(&ctx("bad.vhd", data, &id, &ident, &limits));
            let _ = MbrAnalyzer.analyze(&ctx("bad.raw", data, &id, &ident, &limits));
        }
    }
}
