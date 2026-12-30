//! Single source of truth for what VIEWPOINT can scan.
//!
//! Used by `viewpoint doctor`, the TUI `CAN SCAN` screen, and `docs/CAPABILITIES.md`.

use std::fmt::Write as _;

/// Plain-language format groups displayed to users.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CapabilityGroup {
    Images,
    Documents,
    Email,
    Archives,
    DiskImages,
    Programs,
    WindowsArtifacts,
    NetworkCaptures,
    Media,
    Crypto,
    Scripts,
}

impl CapabilityGroup {
    pub const ALL: [Self; 11] = [
        Self::Images,
        Self::Documents,
        Self::Email,
        Self::Archives,
        Self::DiskImages,
        Self::Programs,
        Self::WindowsArtifacts,
        Self::NetworkCaptures,
        Self::Media,
        Self::Crypto,
        Self::Scripts,
    ];

    /// Plain-language lowercase label for this group.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Images => "images",
            Self::Documents => "documents",
            Self::Email => "email",
            Self::Archives => "archives",
            Self::DiskImages => "disk images",
            Self::Programs => "programs",
            Self::WindowsArtifacts => "windows artifacts",
            Self::NetworkCaptures => "network captures",
            Self::Media => "media",
            Self::Crypto => "crypto & certificates",
            Self::Scripts => "scripts",
        }
    }

    /// Title-cased heading for display.
    #[must_use]
    pub const fn heading(self) -> &'static str {
        match self {
            Self::Images => "Images",
            Self::Documents => "Documents",
            Self::Email => "Email",
            Self::Archives => "Archives",
            Self::DiskImages => "Disk & filesystem images",
            Self::Programs => "Programs",
            Self::WindowsArtifacts => "Windows artifacts",
            Self::NetworkCaptures => "Network captures",
            Self::Media => "Media",
            Self::Crypto => "Crypto & certificates",
            Self::Scripts => "Scripts",
        }
    }
}

/// Honest support level for each format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SupportLevel {
    Full,
    Partial,
    IdentifyOnly,
}

impl SupportLevel {
    /// Short badge label shown in CLI, TUI, and docs.
    #[must_use]
    pub const fn badge(self) -> &'static str {
        match self {
            Self::Full => "FULL",
            Self::Partial => "PARTIAL",
            Self::IdentifyOnly => "IDENTIFY ONLY",
        }
    }
}

/// One entry in the capability registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CapabilityEntry {
    pub group: CapabilityGroup,
    pub format: &'static str,
    pub level: SupportLevel,
    pub notes: &'static str,
}

/// Complete, ordered list of formats VIEWPOINT knows about.
pub const CAPABILITIES: &[CapabilityEntry] = &[
    // Images
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "PNG",
        level: SupportLevel::Full,
        notes: "Chunks, CRC checks, tEXt/zTXt/iTXt, sRGB/gAMA, eXIf (full EXIF/GPS/MakerNote), XML:com.adobe.xmp, ICC, and LSB extraction.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "JPEG",
        level: SupportLevel::Full,
        notes: "Segments, full EXIF/ExifIFD/GPS (decimal degrees)/MakerNote/IFD1 thumbnail, XMP, IPTC-NAA, comments, unusual APP3-APP15 extraction, DQT quality estimate, baseline DCT stats/PoV chi-square, JSteg LSB probe, and trailing data.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "GIF",
        level: SupportLevel::Full,
        notes: "Header, comments, and trailing data carving.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "BMP",
        level: SupportLevel::Full,
        notes: "Header, LSB extraction, and trailing data.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "TIFF",
        level: SupportLevel::Full,
        notes: "Header, byte order, full EXIF/ExifIFD/GPS/MakerNote/IFD1 thumbnail, XMP, and LSB extraction.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "WebP",
        level: SupportLevel::Full,
        notes: "RIFF/WebP chunks, full EXIF/GPS/MakerNote, XMP, and trailing data.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "AVIF / HEIC",
        level: SupportLevel::Partial,
        notes: "Container boxes and trailing data; no pixel decoding.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "ICO / PSD",
        level: SupportLevel::Partial,
        notes: "Header and icon entries only; no image or layer decoding.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "SVG",
        level: SupportLevel::Partial,
        notes: "Scanned as XML/script text; no rendering.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Images,
        format: "RAW",
        level: SupportLevel::IdentifyOnly,
        notes: "Camera RAW decoding is not implemented.",
    },
    // Documents
    CapabilityEntry {
        group: CapabilityGroup::Documents,
        format: "PDF",
        level: SupportLevel::Full,
        notes: "Structure, full /Info dictionary (standard/custom keys, UTF-16BE, dates), uncompressed XMP, incremental revisions, FlateDecode streams, JS/OpenAction/AA, and embedded files.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Documents,
        format: "Office (DOC/XLS/PPT, DOCX, XLSX, PPTX, ODT, EPUB)",
        level: SupportLevel::Partial,
        notes: "Full OOXML core/app/custom properties, comments/tracked-changes/hidden-sheet flags, ODT meta.xml/user-defined props, EPUB OPF metadata, OLE2 SummaryInformation/DocumentSummaryInformation, text preview, external links, and VBA macro extraction; XLM macro sheets and encrypted/DRM documents are not decoded.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Documents,
        format: "JSON / XML / HTML",
        level: SupportLevel::Full,
        notes: "Structural parsing and embedded content inspection.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Documents,
        format: "SQLite 3",
        level: SupportLevel::Partial,
        notes: "Header metadata plus schema-aware read-only Chrome/Firefox History, places.sqlite, downloads, and Cookies (values redacted/present-only); arbitrary table rows are not dumped.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Documents,
        format: "RTF",
        level: SupportLevel::Full,
        notes: "Bounded RTF parser decoding hex (\\'xx) and Unicode (\\uN?) escapes, extracting \\object/\\objdata payloads as child artifacts, flagging \\objupdate/\\objautlink, and detecting DDE/DDEAUTO fields.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Documents,
        format: "Markdown / YAML / CSV",
        level: SupportLevel::IdentifyOnly,
        notes: "Generic text fallback only.",
    },
    // Email
    CapabilityEntry {
        group: CapabilityGroup::Email,
        format: "EML",
        level: SupportLevel::Full,
        notes: "Headers, Reply-To mismatch, URLs, mismatched link text, and recursive attachment scanning.",
    },
    // Archives
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "ZIP",
        level: SupportLevel::Full,
        notes: "Central directory, data descriptors, bounded extraction, and recursive scanning.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "TAR",
        level: SupportLevel::Full,
        notes: "Bounded entry extraction and recursive scanning.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "GZIP",
        level: SupportLevel::Full,
        notes: "Bounded decompression and recursive scanning.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "BZIP2",
        level: SupportLevel::Full,
        notes: "Bounded decompression with CRC32 and bomb guard.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "XZ",
        level: SupportLevel::Full,
        notes: "Bounded decompression with CRC32 and bomb guard.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "Zstandard (Zstd)",
        level: SupportLevel::Full,
        notes: "Bounded decompression with checksum and bomb guard.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "7z",
        level: SupportLevel::Partial,
        notes: "Bounded extraction (Copy/LZMA/LZMA2/Deflate/BZIP2) and encryption detection; encrypted/PPMd/BCJ2 streams not extracted.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "CAB",
        level: SupportLevel::Full,
        notes: "Bounded extraction (MSZIP/LZX/None) and traversal checks.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Archives,
        format: "RAR (RAR4/RAR5)",
        level: SupportLevel::IdentifyOnly,
        notes: "Signature only; proprietary format has no pure-Rust decoder.",
    },
    // Disk & filesystem images
    CapabilityEntry {
        group: CapabilityGroup::DiskImages,
        format: "ISO9660 (ECMA-119)",
        level: SupportLevel::Partial,
        notes: "Walks primary volume descriptor and directory records with bounded extraction; Rock Ridge/Joliet extensions and El Torito boot images not parsed.",
    },
    CapabilityEntry {
        group: CapabilityGroup::DiskImages,
        format: "FAT12 / FAT16 / FAT32",
        level: SupportLevel::Full,
        notes: "Read-only traversal via fatfs with bounded file extraction and recursive scanning.",
    },
    CapabilityEntry {
        group: CapabilityGroup::DiskImages,
        format: "NTFS",
        level: SupportLevel::Partial,
        notes: "Read-only directory/MFT walk via ntfs including named Alternate Data Streams (ADS); deleted record carving and USN journal not parsed.",
    },
    CapabilityEntry {
        group: CapabilityGroup::DiskImages,
        format: "VHD (legacy Virtual PC)",
        level: SupportLevel::Partial,
        notes: "Reads Fixed and Dynamic VHD images via vhd crate and walks embedded MBR/FAT/NTFS/ISO; VHDX and differencing disks not supported.",
    },
    CapabilityEntry {
        group: CapabilityGroup::DiskImages,
        format: "Raw MBR disk image",
        level: SupportLevel::Partial,
        notes: "Parses MBR partition table and walks embedded FAT/NTFS partitions; GPT and ext4/APFS partitions not parsed.",
    },
    // Programs
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "ELF (32/64)",
        level: SupportLevel::Partial,
        notes: "Headers, sections, RWX segments, entropy, GNU build-id, ABI tag, interpreter, compiler .comment, and .gnu_debuglink; no disassembly.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "PE / COFF",
        level: SupportLevel::Full,
        notes: "Headers, sections, RWX, entropy, COFF build timestamp, PE32/PE32+/linker/subsystem, CodeView RSDS PDB path, VS_VERSION_INFO strings, embedded RT_MANIFEST XML, Authenticode presence, and overlay extraction.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "Mach-O (thin & fat 32/64)",
        level: SupportLevel::Partial,
        notes: "Load commands, segments, dylibs, UUID, LC_SOURCE_VERSION, LC_BUILD_VERSION, LC_VERSION_MIN_*, and signature presence; no disassembly.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "WebAssembly (WASM)",
        level: SupportLevel::Partial,
        notes: "Sections, imports, exports, and custom sections; no disassembly.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "Java .class",
        level: SupportLevel::Partial,
        notes: "Version, JDK mapping, and constant pool count; no bytecode disassembly.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "JAR",
        level: SupportLevel::Partial,
        notes: "Scanned as ZIP archive; no manifest parser.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "Android APK",
        level: SupportLevel::Partial,
        notes: "Parses binary AndroidManifest.xml (package, permissions, exported components, debuggable, usesCleartextTraffic) and classes.dex header counts/suspicious API strings; full Dalvik disassembly and signature verification not implemented.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Programs,
        format: "Windows .lnk",
        level: SupportLevel::Full,
        notes: "Parses shortcut target, working dir, window state, and arguments; recursively analyzes arguments.",
    },
    // Windows artifacts
    CapabilityEntry {
        group: CapabilityGroup::WindowsArtifacts,
        format: "Registry hives (REGF)",
        level: SupportLevel::Partial,
        notes: "Parses NTUSER.DAT/SYSTEM/SOFTWARE via notatin for Run/RunOnce, Services, AppInit_DLLs, USBSTOR, and RecentDocs with key path and offset; transaction logs and deleted-key recovery not yet applied.",
    },
    CapabilityEntry {
        group: CapabilityGroup::WindowsArtifacts,
        format: "EVTX event logs",
        level: SupportLevel::Partial,
        notes: "Parses .evtx records via evtx crate and surfaces 4624/4625/4688/7045/4103/4104 (with 4104 script block child extraction); damaged-chunk carving not enabled.",
    },
    CapabilityEntry {
        group: CapabilityGroup::WindowsArtifacts,
        format: "Prefetch (.pf)",
        level: SupportLevel::Full,
        notes: "MAM/Xpress-Huffman decompression and SCCA v30/31 via prefetch-core (executable, run count, last run times, volumes, referenced files) plus legacy SCCA v17/23/26 header fallback.",
    },
    CapabilityEntry {
        group: CapabilityGroup::WindowsArtifacts,
        format: "Recycle Bin ($I)",
        level: SupportLevel::Full,
        notes: "Parses $I v1 (544-byte) and v2 metadata files for original path, original size, and deletion timestamp.",
    },
    CapabilityEntry {
        group: CapabilityGroup::WindowsArtifacts,
        format: "Memory dumps (crashdump / hibernation / ELF core / raw)",
        level: SupportLevel::Partial,
        notes: "Indicator extraction and carving only; not full process/memory reconstruction (carves PE/ELF/REGF fragments, process-name strings, and IP:port strings).",
    },
    // Network captures
    CapabilityEntry {
        group: CapabilityGroup::NetworkCaptures,
        format: "PCAP",
        level: SupportLevel::Full,
        notes: "L2-L4 parsing, TCP reassembly, DNS, HTTP/1.x, TLS metadata, and credential hints.",
    },
    CapabilityEntry {
        group: CapabilityGroup::NetworkCaptures,
        format: "PCAPNG",
        level: SupportLevel::Full,
        notes: "Block parsing, TCP reassembly, DNS, HTTP/1.x, TLS metadata, and credential hints.",
    },
    // Media
    CapabilityEntry {
        group: CapabilityGroup::Media,
        format: "WAV / AVI",
        level: SupportLevel::Partial,
        notes: "RIFF chunks, LIST/INFO, embedded id3 chunk, trailing data, and WAV PCM forensics (LSB probe, DTMF, Morse, ASCII spectrogram extraction); AVI not yet verified on an external sample.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Media,
        format: "FLAC / OGG / MP3",
        level: SupportLevel::Partial,
        notes: "Headers, ID3v2 (T*/W*/COMM/USLT lyrics/APIC cover art), full ID3v1, FLAC Vorbis comments + PICTURE cover art, OGG Vorbis/OpusTags comments, and framing; no audio decoding.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Media,
        format: "MP4 / MOV / M4A",
        level: SupportLevel::Partial,
        notes: "ISOBMFF boxes, mvhd duration, udta GPS (©xyz ISO 6709), meta/ilst atoms, covr cover art, ©lyr lyrics, and trailing data; no video or audio decoding.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Media,
        format: "MKV / WebM",
        level: SupportLevel::Partial,
        notes: "EBML container structure; no video or audio decoding.",
    },
    // Crypto & certificates
    CapabilityEntry {
        group: CapabilityGroup::Crypto,
        format: "X.509 certificates (PEM / DER / PE / PDF)",
        level: SupportLevel::Full,
        notes: "Parses subject, issuer, serial, validity, key algorithm/size, and signature algorithm via x509-parser (standalone PEM/DER, PE Authenticode, PDF /Contents); flags expired, not-yet-valid, self-signed, weak signature (MD2/MD5/SHA-1), and RSA<2048.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Crypto,
        format: "JWT",
        level: SupportLevel::Full,
        notes: "Decodes header and claims JSON; flags alg:none as a High finding.",
    },
    CapabilityEntry {
        group: CapabilityGroup::Crypto,
        format: "OpenSSH public / private keys",
        level: SupportLevel::Full,
        notes: "Parses key type, cipher/kdf header (openssh-key-v1), RSA bit length, and SHA256 fingerprint matching ssh-keygen -lf.",
    },
    // Scripts
    CapabilityEntry {
        group: CapabilityGroup::Scripts,
        format: "Shell / Python / JavaScript / PowerShell",
        level: SupportLevel::Full,
        notes: "Static pattern hints, PowerShell/JS/shell unmasking into child artifacts, and download-and-run warnings.",
    },
];

/// Iterate capability entries belonging to a single group.
pub fn entries_in_group(group: CapabilityGroup) -> impl Iterator<Item = &'static CapabilityEntry> {
    CAPABILITIES.iter().filter(move |e| e.group == group)
}

/// Render the full capability registry as Markdown for `docs/CAPABILITIES.md`.
#[must_use]
pub fn render_capabilities_markdown() -> String {
    let mut out = String::new();
    let _ = writeln!(out, "# What VIEWPOINT Can Scan");
    let _ = writeln!(out);
    let _ = writeln!(
        out,
        "Generated from the single capability registry in `crates/viewpoint-core/src/capabilities.rs`."
    );
    let _ = writeln!(
        out,
        "VIEWPOINT runs on Linux only and scans files made on any system, completely offline."
    );
    let _ = writeln!(out);
    let _ = writeln!(out, "Support levels:");
    let _ = writeln!(
        out,
        "- `FULL` — full static analysis and safe extraction for this format."
    );
    let _ = writeln!(
        out,
        "- `PARTIAL` — useful static inspection with noted limitations."
    );
    let _ = writeln!(
        out,
        "- `IDENTIFY ONLY` — recognized by signature or extension; deep parsing is not implemented."
    );
    let _ = writeln!(out);

    for group in CapabilityGroup::ALL {
        let _ = writeln!(out, "## {}", group.heading());
        let _ = writeln!(out);
        let _ = writeln!(out, "| Format | Support | Notes |");
        let _ = writeln!(out, "|---|---|---|");
        for entry in entries_in_group(group) {
            let _ = writeln!(
                out,
                "| {} | `{}` | {} |",
                entry.format,
                entry.level.badge(),
                entry.notes
            );
        }
        let _ = writeln!(out);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn all_groups_have_entries() {
        for group in CapabilityGroup::ALL {
            assert!(
                entries_in_group(group).next().is_some(),
                "group {} should have at least one entry",
                group.label()
            );
        }
    }

    #[test]
    fn partial_entries_explain_what_is_missing() {
        for entry in CAPABILITIES {
            if entry.level == SupportLevel::Partial {
                assert!(
                    entry.notes.contains(';') || entry.notes.to_lowercase().contains("no "),
                    "PARTIAL entry '{}' must explain what is missing: {}",
                    entry.format,
                    entry.notes
                );
            }
        }
    }

    #[test]
    fn docs_capabilities_md_matches_registry() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let docs_path = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .map(|p| p.join("docs/CAPABILITIES.md"))
            .expect("workspace root");
        let actual = std::fs::read_to_string(&docs_path).expect("read docs/CAPABILITIES.md");
        let expected = render_capabilities_markdown();
        assert_eq!(
            actual.trim_end(),
            expected.trim_end(),
            "docs/CAPABILITIES.md is out of sync with crates/viewpoint-core/src/capabilities.rs"
        );
    }
}
