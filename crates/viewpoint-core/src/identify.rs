use std::path::Path;

use crate::model::{FormatCategory, FormatDetection, Identification};

/// Universally identify an artifact using magic bytes, internal structure, text heuristics,
/// extension mismatch checks, and polyglot detection.
#[must_use]
pub fn identify(data: &[u8], name: &str) -> Identification {
    if data.is_empty() {
        return Identification {
            primary: FormatDetection {
                id: "empty".to_string(),
                label: "Empty file".to_string(),
                mime: "application/x-empty".to_string(),
                category: FormatCategory::Unknown,
                confidence: 100,
                evidence: "0 bytes".to_string(),
            },
            alternatives: Vec::new(),
            extension_mismatch: None,
            is_polyglot: false,
        };
    }

    let mut detections = Vec::new();
    detect_magic(data, &mut detections);
    detect_windows_by_name(data, name, &mut detections);
    // EPUB files with a deflated `mimetype` entry won't expose the raw
    // `mimetypeapplication/epub+zip` string in the ZIP header window.
    if extension_lower(name) == "epub"
        && detections.iter().any(|d| d.id == "zip")
        && !detections.iter().any(|d| d.id == "epub")
        && memmem(
            &data[..data.len().min(512 * 1024)],
            b"META-INF/container.xml",
        )
    {
        push(
            &mut detections,
            "epub",
            "EPUB e-book",
            "application/epub+zip",
            FormatCategory::Document,
            96,
            "ZIP with .epub extension and META-INF/container.xml",
        );
    }
    detect_text_and_code(data, name, &mut detections);

    if detections.is_empty() {
        let ext_lower = extension_lower(name);
        if is_mostly_printable_utf8(data) {
            detections.push(FormatDetection {
                id: "text".to_string(),
                label: "Plain text".to_string(),
                mime: "text/plain".to_string(),
                category: FormatCategory::Text,
                confidence: 65,
                evidence: format!("Valid UTF-8 printable text (ext: {ext_lower:?})"),
            });
        } else {
            detections.push(FormatDetection {
                id: "binary".to_string(),
                label: "Generic binary data".to_string(),
                mime: "application/octet-stream".to_string(),
                category: FormatCategory::Binary,
                confidence: 40,
                evidence: "No known magic signature matched".to_string(),
            });
        }
    }

    // Sort highest confidence first, keeping deterministic ordering.
    detections.sort_by(|a, b| b.confidence.cmp(&a.confidence).then(a.id.cmp(&b.id)));
    detections.dedup_by(|a, b| a.id == b.id);

    let primary = detections.remove(0);
    let is_polyglot = detections.iter().any(|d| {
        d.confidence >= 80
            && d.category != primary.category
            && !matches!(
                (primary.id.as_str(), d.id.as_str()),
                ("jar", "zip")
                    | ("docx", "zip")
                    | ("xlsx", "zip")
                    | ("pptx", "zip")
                    | ("epub", "zip")
                    | ("odt", "zip")
                    | ("svg", "xml")
            )
    });

    let extension_mismatch = check_extension_mismatch(&primary, name);

    Identification {
        primary,
        alternatives: detections,
        extension_mismatch,
        is_polyglot,
    }
}

fn push(
    out: &mut Vec<FormatDetection>,
    id: &str,
    label: &str,
    mime: &str,
    category: FormatCategory,
    confidence: u8,
    evidence: impl Into<String>,
) {
    out.push(FormatDetection {
        id: id.to_string(),
        label: label.to_string(),
        mime: mime.to_string(),
        category,
        confidence,
        evidence: evidence.into(),
    });
}

fn detect_magic(data: &[u8], out: &mut Vec<FormatDetection>) {
    // Images
    if data.starts_with(b"\x89PNG\r\n\x1a\n") {
        push(
            out,
            "png",
            "PNG image",
            "image/png",
            FormatCategory::Image,
            99,
            "PNG signature 89 50 4E 47 0D 0A 1A 0A",
        );
    }
    if data.starts_with(&[0xFF, 0xD8, 0xFF]) {
        push(
            out,
            "jpeg",
            "JPEG image",
            "image/jpeg",
            FormatCategory::Image,
            98,
            "JPEG SOI marker FF D8 FF",
        );
    }
    if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
        push(
            out,
            "gif",
            "GIF image",
            "image/gif",
            FormatCategory::Image,
            98,
            "GIF87a/GIF89a header",
        );
    }
    if data.starts_with(b"BM") && data.len() >= 14 {
        push(
            out,
            "bmp",
            "BMP image",
            "image/bmp",
            FormatCategory::Image,
            75,
            "BM header",
        );
    }
    if data.starts_with(b"II*\x00") || data.starts_with(b"MM\x00*") {
        push(
            out,
            "tiff",
            "TIFF image",
            "image/tiff",
            FormatCategory::Image,
            90,
            "TIFF byte-order header",
        );
    } else if data.len() >= 8
        && ((data.starts_with(b"II+\x00") && data[4..8] == [0x08, 0x00, 0x00, 0x00])
            || (data.starts_with(b"MM\x00+") && data[4..8] == [0x00, 0x08, 0x00, 0x00]))
    {
        push(
            out,
            "tiff",
            "BigTIFF image",
            "image/tiff",
            FormatCategory::Image,
            90,
            "BigTIFF byte-order header (64-bit offsets)",
        );
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WEBP" {
        push(
            out,
            "webp",
            "WebP image",
            "image/webp",
            FormatCategory::Image,
            98,
            "RIFF/WEBP container",
        );
    }
    if data.len() >= 12 && &data[4..8] == b"ftyp" {
        let box_size = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let brand = &data[8..12];
        if (box_size >= 12 || box_size == 1)
            && brand
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b' ')
        {
            if brand == b"avif" || brand == b"avis" {
                push(
                    out,
                    "avif",
                    "AVIF image",
                    "image/avif",
                    FormatCategory::Image,
                    95,
                    "ISOBMFF ftyp avif",
                );
            } else if matches!(
                brand,
                b"heic" | b"heix" | b"hevc" | b"hevx" | b"mif1" | b"msf1"
            ) {
                push(
                    out,
                    "heic",
                    "HEIC/HEIF image",
                    "image/heic",
                    FormatCategory::Image,
                    93,
                    "ISOBMFF ftyp heic/mif1",
                );
            } else if matches!(brand, b"M4A " | b"M4B ") {
                push(
                    out,
                    "m4a",
                    "M4A audio",
                    "audio/mp4",
                    FormatCategory::Media,
                    94,
                    "ISOBMFF ftyp M4A",
                );
            } else if brand == b"qt  " {
                push(
                    out,
                    "mov",
                    "QuickTime MOV video",
                    "video/quicktime",
                    FormatCategory::Media,
                    94,
                    "ISOBMFF ftyp qt",
                );
            } else {
                push(
                    out,
                    "mp4",
                    "MP4 media container",
                    "video/mp4",
                    FormatCategory::Media,
                    88,
                    "ISOBMFF ftyp box",
                );
            }
        }
    }
    if data.starts_with(&[0x00, 0x00, 0x01, 0x00]) {
        push(
            out,
            "ico",
            "ICO icon",
            "image/x-icon",
            FormatCategory::Image,
            70,
            "ICO directory signature",
        );
    }
    if data.starts_with(b"8BPS") {
        push(
            out,
            "psd",
            "Adobe Photoshop PSD",
            "image/vnd.adobe.photoshop",
            FormatCategory::Image,
            96,
            "8BPS header",
        );
    }

    // Documents (ISO 32000-2 allows %PDF- header within first 1024 bytes)
    if data.starts_with(b"%PDF-") {
        push(
            out,
            "pdf",
            "PDF document",
            "application/pdf",
            FormatCategory::Document,
            99,
            "%PDF- header",
        );
    } else if let Some(pdf_off) = data[..data.len().min(1024)]
        .windows(5)
        .position(|w| w == b"%PDF-")
    {
        let preamble = &data[..pdf_off];
        let has_non_ws_text = preamble.iter().any(|&b| b.is_ascii_alphabetic());
        let looks_like_markdown_or_prose = preamble.starts_with(b"# ")
            || preamble.windows(3).any(|w| w == b"```")
            || (has_non_ws_text && is_mostly_printable_utf8(preamble) && preamble.len() >= 16);
        if !looks_like_markdown_or_prose {
            push(
                out,
                "pdf",
                "PDF document",
                "application/pdf",
                FormatCategory::Document,
                95,
                "%PDF- header within first 1024 bytes (ISO 32000-2)",
            );
        }
    }
    if data.starts_with(b"{\\rtf") {
        push(
            out,
            "rtf",
            "Rich Text Format (RTF)",
            "application/rtf",
            FormatCategory::Document,
            95,
            "{\\rtf header",
        );
    }

    // Archives
    if data.starts_with(b"PK\x03\x04")
        || data.starts_with(b"PK\x05\x06")
        || data.starts_with(b"PK\x07\x08")
    {
        let window = &data[..data.len().min(512 * 1024)];
        if memmem(window, b"AndroidManifest.xml") && memmem(window, b"classes.dex") {
            push(
                out,
                "apk",
                "Android APK package",
                "application/vnd.android.package-archive",
                FormatCategory::Executable,
                96,
                "ZIP with AndroidManifest.xml and classes.dex",
            );
        } else if memmem(window, b"META-INF/MANIFEST.MF") {
            push(
                out,
                "jar",
                "Java JAR archive",
                "application/java-archive",
                FormatCategory::Executable,
                94,
                "ZIP with META-INF/MANIFEST.MF",
            );
        } else if memmem(window, b"word/document.xml") {
            push(
                out,
                "docx",
                "Word DOCX document",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
                FormatCategory::Document,
                95,
                "ZIP with word/document.xml",
            );
        } else if memmem(window, b"xl/workbook.xml") {
            push(
                out,
                "xlsx",
                "Excel XLSX spreadsheet",
                "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                FormatCategory::Document,
                95,
                "ZIP with xl/workbook.xml",
            );
        } else if memmem(window, b"ppt/presentation.xml") {
            push(
                out,
                "pptx",
                "PowerPoint PPTX presentation",
                "application/vnd.openxmlformats-officedocument.presentationml.presentation",
                FormatCategory::Document,
                95,
                "ZIP with ppt/presentation.xml",
            );
        } else if memmem(window, b"application/epub+zip") || memmem(data, b"META-INF/container.xml")
        {
            push(
                out,
                "epub",
                "EPUB e-book",
                "application/epub+zip",
                FormatCategory::Document,
                96,
                "ZIP with EPUB mimetype",
            );
        } else if memmem(window, b"mimetypeapplication/vnd.oasis.opendocument.text") {
            push(
                out,
                "odt",
                "OpenDocument Text (ODT)",
                "application/vnd.oasis.opendocument.text",
                FormatCategory::Document,
                96,
                "ZIP with ODT mimetype",
            );
        }
        push(
            out,
            "zip",
            "ZIP archive",
            "application/zip",
            FormatCategory::Archive,
            92,
            "PK local/central header",
        );
    }
    if data.starts_with(&[0x1F, 0x8B, 0x08]) {
        push(
            out,
            "gzip",
            "GZIP compressed data",
            "application/gzip",
            FormatCategory::Archive,
            97,
            "GZIP magic 1F 8B 08",
        );
    }
    if data.starts_with(b"BZh") && data.len() >= 4 && (b'1'..=b'9').contains(&data[3]) {
        push(
            out,
            "bzip2",
            "BZIP2 compressed data",
            "application/x-bzip2",
            FormatCategory::Archive,
            96,
            "BZh block header",
        );
    }
    if data.starts_with(&[0xFD, b'7', b'z', b'X', b'Z', 0x00]) {
        push(
            out,
            "xz",
            "XZ compressed data",
            "application/x-xz",
            FormatCategory::Archive,
            98,
            "XZ magic FD 37 7A 58 5A 00",
        );
    }
    if data.starts_with(&[0x28, 0xB5, 0x2F, 0xFD]) {
        push(
            out,
            "zstd",
            "Zstandard compressed data",
            "application/zstd",
            FormatCategory::Archive,
            98,
            "Zstd frame magic",
        );
    }
    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        push(
            out,
            "7z",
            "7-Zip archive",
            "application/x-7z-compressed",
            FormatCategory::Archive,
            99,
            "7z signature",
        );
    }
    if data.starts_with(b"Rar!\x1a\x07") {
        push(
            out,
            "rar",
            "RAR archive",
            "application/vnd.rar",
            FormatCategory::Archive,
            98,
            "RAR signature",
        );
    }
    if data.starts_with(b"MSCF") {
        push(
            out,
            "cab",
            "Microsoft Cabinet (CAB)",
            "application/vnd.ms-cab-compressed",
            FormatCategory::Archive,
            95,
            "MSCF signature",
        );
    }
    if data.len() >= 265 && &data[257..262] == b"ustar" {
        push(
            out,
            "tar",
            "TAR archive",
            "application/x-tar",
            FormatCategory::Archive,
            96,
            "POSIX ustar magic at offset 257",
        );
    }

    // Executables
    if data.starts_with(b"\x7FELF") {
        push(
            out,
            "elf",
            "ELF executable/object",
            "application/x-elf",
            FormatCategory::Executable,
            99,
            "ELF magic 7F 45 4C 46",
        );
    }
    if data.starts_with(b"MZ") && data.len() >= 64 {
        let pe_off = u32::from_le_bytes([data[60], data[61], data[62], data[63]]) as usize;
        if data
            .get(pe_off..)
            .is_some_and(|s| s.starts_with(b"PE\x00\x00"))
        {
            push(
                out,
                "pe",
                "PE/COFF Windows executable",
                "application/vnd.microsoft.portable-executable",
                FormatCategory::Executable,
                99,
                "MZ header with valid PE signature",
            );
        } else {
            push(
                out,
                "dos_mz",
                "DOS MZ executable",
                "application/x-dosexec",
                FormatCategory::Executable,
                75,
                "MZ header",
            );
        }
    }
    if data.len() >= 4 {
        let magic = &data[0..4];
        if matches!(
            magic,
            b"\xFE\xED\xFA\xCE"
                | b"\xFE\xED\xFA\xCF"
                | b"\xCE\xFA\xED\xFE"
                | b"\xCF\xFA\xED\xFE"
                | b"\xCA\xFE\xBA\xBE"
                | b"\xCA\xFE\xBA\xBF"
        ) {
            if matches!(magic, b"\xCA\xFE\xBA\xBE" | b"\xCA\xFE\xBA\xBF") && data.len() >= 8 {
                let n = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
                if magic == b"\xCA\xFE\xBA\xBE" && n >= 40 {
                    push(
                        out,
                        "java_class",
                        "Java class bytecode",
                        "application/java-vm",
                        FormatCategory::Executable,
                        92,
                        "CAFEBABE with Java class version",
                    );
                } else if (1..=39).contains(&n) {
                    push(
                        out,
                        "macho",
                        "Mach-O Fat binary",
                        "application/x-mach-binary",
                        FormatCategory::Executable,
                        92,
                        "CAFEBABE/CAFEBABF universal binary header",
                    );
                }
            } else {
                push(
                    out,
                    "macho",
                    "Mach-O binary",
                    "application/x-mach-binary",
                    FormatCategory::Executable,
                    96,
                    "Mach-O magic",
                );
            }
        }
    }
    if data.starts_with(b"\x00asm") && data.len() >= 8 {
        push(
            out,
            "wasm",
            "WebAssembly module",
            "application/wasm",
            FormatCategory::Executable,
            98,
            "\\0asm magic",
        );
    }

    // Network captures
    if data.len() >= 24 {
        let m = &data[0..4];
        if matches!(
            m,
            b"\xD4\xC3\xB2\xA1" | b"\xA1\xB2\xC3\xD4" | b"\x4D\x3C\xB2\xA1" | b"\xA1\xB2\x3C\x4D"
        ) {
            push(
                out,
                "pcap",
                "PCAP packet capture",
                "application/vnd.tcpdump.pcap",
                FormatCategory::Network,
                97,
                "PCAP global header magic",
            );
        } else if m == b"\x0A\x0D\x0D\x0A" {
            push(
                out,
                "pcapng",
                "PCAPNG packet capture",
                "application/x-pcapng",
                FormatCategory::Network,
                98,
                "PCAPNG SHB magic",
            );
        }
    }

    // Media
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"WAVE" {
        push(
            out,
            "wav",
            "WAV audio",
            "audio/wav",
            FormatCategory::Media,
            98,
            "RIFF/WAVE header",
        );
    }
    if data.len() >= 12 && &data[0..4] == b"RIFF" && &data[8..12] == b"AVI " {
        push(
            out,
            "avi",
            "AVI video",
            "video/x-msvideo",
            FormatCategory::Media,
            98,
            "RIFF/AVI header",
        );
    }
    if data.starts_with(b"fLaC") {
        push(
            out,
            "flac",
            "FLAC audio",
            "audio/flac",
            FormatCategory::Media,
            98,
            "fLaC magic",
        );
    }
    if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        push(
            out,
            "ole",
            "Legacy Office OLE/CFBF document",
            "application/x-ole-storage",
            FormatCategory::Document,
            96,
            "CFBF/OLE2 magic D0 CF 11 E0 A1 B1 1A E1",
        );
    }
    if data.len() >= 20
        && data[..20]
            == [
                0x4C, 0x00, 0x00, 0x00, 0x01, 0x14, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
            ]
    {
        push(
            out,
            "lnk",
            "Windows Shortcut (.lnk)",
            "application/x-ms-shortcut",
            FormatCategory::Binary,
            98,
            "Shell Link header 4C 00 00 00 + LinkCLSID",
        );
    }
    if data.starts_with(b"OggS") {
        push(
            out,
            "ogg",
            "OGG media container",
            "application/ogg",
            FormatCategory::Media,
            97,
            "OggS page header",
        );
    }
    if data.starts_with(b"ID3") || (data.len() >= 2 && data[0] == 0xFF && (data[1] & 0xE0) == 0xE0)
    {
        let conf = if data.starts_with(b"ID3") { 94 } else { 60 };
        push(
            out,
            "mp3",
            "MP3 audio",
            "audio/mpeg",
            FormatCategory::Media,
            conf,
            "ID3 tag or MPEG frame sync",
        );
    }
    if data.starts_with(&[0x1A, 0x45, 0xDF, 0xA3]) {
        let window = &data[..data.len().min(64)];
        if memmem(window, b"webm") {
            push(
                out,
                "webm",
                "WebM video",
                "video/webm",
                FormatCategory::Media,
                96,
                "EBML header with webm doctype",
            );
        } else {
            push(
                out,
                "mkv",
                "Matroska MKV video",
                "video/x-matroska",
                FormatCategory::Media,
                93,
                "EBML header",
            );
        }
    }

    // Data / Databases
    if data.starts_with(b"SQLite format 3\x00") {
        push(
            out,
            "sqlite",
            "SQLite 3 database",
            "application/vnd.sqlite3",
            FormatCategory::Data,
            99,
            "SQLite format 3 header",
        );
    }

    // Windows forensic artifacts
    if data.len() >= 32 && data.starts_with(b"MDMP") && data[4] == 0x93 && data[5] == 0xA7 {
        push(
            out,
            "win_minidump",
            "Windows minidump (MDMP)",
            "application/x-windows-minidump",
            FormatCategory::Data,
            98,
            "MDMP Windows Minidump signature (0x504D444D, v0xA793)",
        );
    }
    if data.len() >= 16 && (data.starts_with(b"PAGEDUMP") || data.starts_with(b"PAGEDU64")) {
        push(
            out,
            "win_crashdump",
            "Windows crash dump",
            "application/x-windows-crashdump",
            FormatCategory::Data,
            97,
            "PAGEDUMP/PAGEDU64 crash dump signature",
        );
    }
    if data.len() >= 16 && (data.starts_with(b"HIBR") || data.starts_with(b"WAKE")) {
        push(
            out,
            "win_hiberfil",
            "Windows hibernation file",
            "application/x-windows-hibernation",
            FormatCategory::Data,
            90,
            "HIBR/WAKE hibernation signature",
        );
    }
    if data.len() >= 20 && data.starts_with(b"\x7FELF") {
        let e_type = if data[5] == 2 {
            u16::from_be_bytes([data[16], data[17]])
        } else {
            u16::from_le_bytes([data[16], data[17]])
        };
        if e_type == 4 {
            push(
                out,
                "elf_core",
                "ELF core dump",
                "application/x-coredump",
                FormatCategory::Data,
                99,
                "ELF header with e_type=ET_CORE (4)",
            );
        }
    }
    if data.starts_with(b"regf") && data.len() >= 32 {
        push(
            out,
            "regf",
            "Windows Registry hive (REGF)",
            "application/x-windows-registry-hive",
            FormatCategory::Data,
            97,
            "regf hive base block signature",
        );
    }
    if data.starts_with(b"ElfFile\x00") && data.len() >= 128 {
        push(
            out,
            "evtx",
            "Windows Event Log (EVTX)",
            "application/x-evtx",
            FormatCategory::Data,
            98,
            "ElfFile\\0 header signature",
        );
    }
    if data.len() >= 84 && &data[4..8] == b"SCCA" {
        let ver = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
        if matches!(ver, 17 | 23 | 26 | 30 | 31) {
            push(
                out,
                "prefetch",
                "Windows Prefetch (.pf)",
                "application/x-windows-prefetch",
                FormatCategory::Data,
                96,
                format!("SCCA v{ver} prefetch signature"),
            );
        }
    } else if data.len() >= 8 && &data[0..3] == b"MAM" && data[3] == 0x04 {
        push(
            out,
            "prefetch",
            "Windows Prefetch (.pf, MAM compressed)",
            "application/x-windows-prefetch",
            FormatCategory::Data,
            95,
            "MAM\\x04 Xpress-Huffman prefetch wrapper",
        );
    }

    // Disk and filesystem images
    if data.len() >= 32_768 + 7 && &data[32_768..32_768 + 7] == b"\x01CD001\x01" {
        push(
            out,
            "iso9660",
            "ISO9660 disc image",
            "application/x-iso9660-image",
            FormatCategory::Archive,
            98,
            "ECMA-119 CD001 primary volume descriptor at offset 0x8000",
        );
    }
    if data.len() >= 512 && data[510] == 0x55 && data[511] == 0xAA && &data[3..11] == b"NTFS    " {
        push(
            out,
            "ntfs",
            "NTFS filesystem image",
            "application/x-ntfs-image",
            FormatCategory::Archive,
            97,
            "NTFS OEM signature with 0x55AA boot sector marker",
        );
    }
    if data.len() >= 512
        && data[510] == 0x55
        && data[511] == 0xAA
        && (matches!(&data[54..62], b"FAT12   " | b"FAT16   " | b"FAT     ")
            || &data[82..90] == b"FAT32   ")
    {
        let label = if &data[82..90] == b"FAT32   " {
            "FAT32 filesystem image"
        } else if &data[54..62] == b"FAT16   " {
            "FAT16 filesystem image"
        } else if &data[54..62] == b"FAT12   " {
            "FAT12 filesystem image"
        } else {
            "FAT filesystem image"
        };
        push(
            out,
            "fat",
            label,
            "application/x-fat-image",
            FormatCategory::Archive,
            94,
            "FAT BPB signature with 0x55AA boot sector marker",
        );
    }
    if data.len() >= 512
        && (data.starts_with(b"conectix") || data[data.len() - 512..].starts_with(b"conectix"))
    {
        push(
            out,
            "vhd",
            "VHD virtual disk image",
            "application/x-vhd",
            FormatCategory::Archive,
            96,
            "MS-VHD 'conectix' cookie signature",
        );
    } else if data.len() >= 1024 && data[510] == 0x55 && data[511] == 0xAA {
        // Check MBR partition table entries (offsets 446..510)
        let mut has_valid_part = false;
        for i in 0..4 {
            let e = &data[446 + i * 16..446 + (i + 1) * 16];
            let status = e[0];
            let ptype = e[4];
            let lba_start = u32::from_le_bytes([e[8], e[9], e[10], e[11]]) as u64;
            let sectors = u32::from_le_bytes([e[12], e[13], e[14], e[15]]) as u64;
            if (status == 0x00 || status == 0x80)
                && ptype != 0
                && lba_start > 0
                && sectors > 0
                && lba_start
                    .checked_mul(512)
                    .is_some_and(|off| off < data.len() as u64)
            {
                has_valid_part = true;
                break;
            }
        }
        if has_valid_part {
            push(
                out,
                "mbr_disk",
                "Raw MBR disk image",
                "application/x-raw-disk-image",
                FormatCategory::Archive,
                75,
                "MBR 0x55AA signature with valid partition entry",
            );
        }
    }
}

fn detect_windows_by_name(data: &[u8], name: &str, out: &mut Vec<FormatDetection>) {
    // Handle child artifact prefixes from archives/filesystems:
    // e.g. `case.zip.$I123.txt`, `case.zip:$I123`, `fat:/$I123`, `C:\$Recycle.Bin\$I123`.
    let base = name.rsplit(['/', '\\', ':']).next().unwrap_or(name);
    let looks_like_i = base
        .as_bytes()
        .get(..2)
        .is_some_and(|p| p.eq_ignore_ascii_case(b"$I"))
        || base.to_ascii_lowercase().contains(".$i");
    if !looks_like_i || data.len() < 28 {
        return;
    }
    let version = u64::from_le_bytes([
        data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
    ]);
    if version == 1 && data.len() == 544 {
        push(
            out,
            "recycle_bin_i",
            "Windows Recycle Bin $I metadata (v1)",
            "application/x-windows-recycle-bin",
            FormatCategory::Data,
            92,
            "$I filename with v1 544-byte header",
        );
    } else if version == 2 {
        let path_chars = u32::from_le_bytes([data[24], data[25], data[26], data[27]]) as usize;
        if (2..=4096).contains(&path_chars)
            && path_chars
                .checked_mul(2)
                .and_then(|b| b.checked_add(28))
                .is_some_and(|total| total == data.len())
        {
            push(
                out,
                "recycle_bin_i",
                "Windows Recycle Bin $I metadata (v2)",
                "application/x-windows-recycle-bin",
                FormatCategory::Data,
                94,
                "$I filename with v2 header and matching UTF-16 path length",
            );
        }
    }
}

fn detect_text_and_code(data: &[u8], name: &str, out: &mut Vec<FormatDetection>) {
    let sample_len = data.len().min(8192);
    let sample = &data[..sample_len];
    if !is_mostly_printable_utf8(sample) {
        return;
    }
    let text = String::from_utf8_lossy(sample);
    let trimmed = text.trim_start();
    let markup_trimmed = strip_leading_markup_comments(trimmed);
    let lower = markup_trimmed.to_ascii_lowercase();
    let ext = extension_lower(name);

    if lower.starts_with("<?xml")
        || (ext == "xml"
            && lower.starts_with('<')
            && !lower.starts_with("<!doctype html")
            && !lower.starts_with("<html"))
    {
        push(
            out,
            "xml",
            "XML document",
            "application/xml",
            FormatCategory::Document,
            90,
            "<?xml declaration or XML root element",
        );
    }
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        push(
            out,
            "html",
            "HTML document",
            "text/html",
            FormatCategory::Document,
            92,
            "HTML doctype/root tag",
        );
    }
    if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
        push(
            out,
            "svg",
            "SVG vector image",
            "image/svg+xml",
            FormatCategory::Image,
            93,
            "<svg root element",
        );
    }
    // RFC 5322 email header detection (works even without `.eml` extension).
    {
        let header_block = trimmed
            .split("\r\n\r\n")
            .next()
            .unwrap_or(trimmed)
            .split("\n\n")
            .next()
            .unwrap_or(trimmed);
        let mut has_from = false;
        let mut other_headers = 0usize;
        for line in header_block.lines().take(64) {
            let l = line.to_ascii_lowercase();
            if l.starts_with("from:") {
                has_from = true;
            } else if l.starts_with("to:")
                || l.starts_with("subject:")
                || l.starts_with("date:")
                || l.starts_with("mime-version:")
                || l.starts_with("message-id:")
                || l.starts_with("return-path:")
            {
                other_headers += 1;
            }
        }
        if has_from && other_headers >= 2 {
            push(
                out,
                "eml",
                "EML email message",
                "message/rfc822",
                FormatCategory::Document,
                84,
                "RFC 5322 email headers (From + standard headers)",
            );
        }
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && (trimmed.contains(':') || trimmed.contains(','))
        && ext == "json"
    {
        push(
            out,
            "json",
            "JSON document",
            "application/json",
            FormatCategory::Document,
            88,
            "JSON syntax + .json extension",
        );
    } else if (trimmed.starts_with('{')
        && trimmed.trim_end().ends_with('}')
        && trimmed.contains("\":"))
        || (trimmed.starts_with('[') && trimmed.trim_end().ends_with(']'))
    {
        push(
            out,
            "json",
            "JSON document",
            "application/json",
            FormatCategory::Document,
            72,
            "JSON structural delimiters",
        );
    }

    // Shebang detection
    if let Some(first_line) = trimmed.lines().next()
        && let Some(rest) = first_line.strip_prefix("#!")
    {
        let mut parts = rest.split_whitespace();
        let interpreter = parts.next().and_then(|tok| {
            let base = tok.rsplit('/').next().unwrap_or(tok);
            if base == "env" {
                parts
                    .find(|arg| !arg.starts_with('-'))
                    .map(|a| a.rsplit('/').next().unwrap_or(a))
            } else {
                Some(base)
            }
        });
        let interp_lc = interpreter.unwrap_or("").to_ascii_lowercase();
        if interp_lc.starts_with("python") {
            push(
                out,
                "python",
                "Python script",
                "text/x-python",
                FormatCategory::Code,
                94,
                format!("shebang: {first_line}"),
            );
        } else if matches!(interp_lc.as_str(), "node" | "nodejs" | "deno" | "bun") {
            push(
                out,
                "javascript",
                "JavaScript script",
                "text/javascript",
                FormatCategory::Code,
                92,
                format!("shebang: {first_line}"),
            );
        } else if matches!(
            interp_lc.as_str(),
            "sh" | "bash" | "zsh" | "dash" | "ash" | "ksh"
        ) {
            push(
                out,
                "shell",
                "Shell script",
                "text/x-shellscript",
                FormatCategory::Code,
                94,
                format!("shebang: {first_line}"),
            );
        } else if interp_lc == "ruby" {
            push(
                out,
                "ruby",
                "Ruby script",
                "text/x-ruby",
                FormatCategory::Code,
                92,
                format!("shebang: {first_line}"),
            );
        } else if interp_lc.starts_with("php") {
            push(
                out,
                "php",
                "PHP script",
                "text/x-php",
                FormatCategory::Code,
                92,
                format!("shebang: {first_line}"),
            );
        } else if interp_lc.starts_with("lua") {
            push(
                out,
                "lua",
                "Lua script",
                "text/x-lua",
                FormatCategory::Code,
                92,
                format!("shebang: {first_line}"),
            );
        }
    }

    if lower.starts_with("<?php") {
        push(
            out,
            "php",
            "PHP script",
            "text/x-php",
            FormatCategory::Code,
            90,
            "<?php opening tag",
        );
    }

    // Extension + content corroboration for code/markup
    match ext.as_str() {
        "rs" => push(
            out,
            "rust",
            "Rust source",
            "text/x-rust",
            FormatCategory::Code,
            78,
            ".rs extension + UTF-8 text",
        ),
        "py" => push(
            out,
            "python",
            "Python source",
            "text/x-python",
            FormatCategory::Code,
            78,
            ".py extension + UTF-8 text",
        ),
        "js" | "mjs" | "cjs" => push(
            out,
            "javascript",
            "JavaScript source",
            "text/javascript",
            FormatCategory::Code,
            76,
            "JS extension + UTF-8 text",
        ),
        "ts" | "tsx" => push(
            out,
            "typescript",
            "TypeScript source",
            "text/typescript",
            FormatCategory::Code,
            76,
            "TS extension + UTF-8 text",
        ),
        "c" | "h" => push(
            out,
            "c",
            "C source",
            "text/x-c",
            FormatCategory::Code,
            72,
            "C extension + UTF-8 text",
        ),
        "cpp" | "cc" | "cxx" | "hpp" => push(
            out,
            "cpp",
            "C++ source",
            "text/x-c++",
            FormatCategory::Code,
            72,
            "C++ extension + UTF-8 text",
        ),
        "go" => push(
            out,
            "go",
            "Go source",
            "text/x-go",
            FormatCategory::Code,
            76,
            ".go extension + UTF-8 text",
        ),
        "java" => push(
            out,
            "java",
            "Java source",
            "text/x-java",
            FormatCategory::Code,
            76,
            ".java extension + UTF-8 text",
        ),
        "sh" | "bash" => push(
            out,
            "shell",
            "Shell script",
            "text/x-shellscript",
            FormatCategory::Code,
            76,
            "shell extension + UTF-8 text",
        ),
        "ps1" => push(
            out,
            "powershell",
            "PowerShell script",
            "text/x-powershell",
            FormatCategory::Code,
            78,
            ".ps1 extension + UTF-8 text",
        ),
        "sql" => push(
            out,
            "sql",
            "SQL script",
            "application/sql",
            FormatCategory::Code,
            76,
            ".sql extension + UTF-8 text",
        ),
        "yaml" | "yml" => push(
            out,
            "yaml",
            "YAML document",
            "application/yaml",
            FormatCategory::Document,
            74,
            "YAML extension + UTF-8 text",
        ),
        "csv" => push(
            out,
            "csv",
            "CSV table",
            "text/csv",
            FormatCategory::Document,
            74,
            ".csv extension + UTF-8 text",
        ),
        "md" | "markdown" => push(
            out,
            "markdown",
            "Markdown document",
            "text/markdown",
            FormatCategory::Document,
            75,
            "Markdown extension + UTF-8 text",
        ),
        "lua" => push(
            out,
            "lua",
            "Lua script",
            "text/x-lua",
            FormatCategory::Code,
            76,
            ".lua extension + UTF-8 text",
        ),
        "eml" => push(
            out,
            "eml",
            "EML email message",
            "message/rfc822",
            FormatCategory::Document,
            90,
            ".eml extension + UTF-8 text",
        ),
        "rb" => push(
            out,
            "ruby",
            "Ruby source",
            "text/x-ruby",
            FormatCategory::Code,
            76,
            ".rb extension + UTF-8 text",
        ),
        _ => {}
    }
}

fn check_extension_mismatch(primary: &FormatDetection, name: &str) -> Option<String> {
    let ext = extension_lower(name);
    if ext.is_empty() {
        return None;
    }
    let matches_ext = match primary.id.as_str() {
        "png" => ext == "png",
        "jpeg" => matches!(ext.as_str(), "jpg" | "jpeg" | "jpe" | "jfif"),
        "gif" => ext == "gif",
        "bmp" => ext == "bmp",
        "tiff" => matches!(ext.as_str(), "tif" | "tiff" | "cr2" | "dng" | "nef" | "arw"),
        "webp" => ext == "webp",
        "pdf" => ext == "pdf",
        "zip" => matches!(
            ext.as_str(),
            "zip" | "jar" | "docx" | "xlsx" | "pptx" | "epub" | "odt" | "apk" | "whl"
        ),
        "jar" => matches!(ext.as_str(), "jar" | "war" | "ear" | "apk" | "aar"),
        "docx" => matches!(ext.as_str(), "docx" | "docm" | "dotx" | "dotm"),
        "xlsx" => matches!(ext.as_str(), "xlsx" | "xlsm" | "xltx" | "xltm"),
        "pptx" => matches!(ext.as_str(), "pptx" | "pptm" | "potx" | "potm"),
        "epub" => ext == "epub",
        "odt" => matches!(ext.as_str(), "odt" | "ott" | "ods" | "odp"),
        "avif" => ext == "avif",
        "heic" => matches!(ext.as_str(), "heic" | "heif" | "hif"),
        "m4a" => matches!(ext.as_str(), "m4a" | "m4b" | "mp4"),
        "mov" => matches!(ext.as_str(), "mov" | "qt"),
        "psd" => ext == "psd",
        "rtf" => ext == "rtf",
        "cab" => ext == "cab",
        "avi" => ext == "avi",
        "webm" => ext == "webm",
        "mkv" => matches!(ext.as_str(), "mkv" | "mka"),
        "gzip" => matches!(ext.as_str(), "gz" | "gzip" | "tgz"),
        "tar" => ext == "tar",
        "bzip2" => matches!(ext.as_str(), "bz2" | "bzip2" | "tbz" | "tbz2"),
        "xz" => ext == "xz",
        "zstd" => matches!(ext.as_str(), "zst" | "zstd"),
        "7z" => ext == "7z",
        "rar" => ext == "rar",
        "elf" => matches!(ext.as_str(), "elf" | "so" | "o" | "bin" | "out"),
        "pe" => matches!(ext.as_str(), "exe" | "dll" | "sys" | "scr" | "ocx"),
        "macho" => matches!(
            ext.as_str(),
            "macho" | "dylib" | "bundle" | "so" | "o" | "bin" | "out" | "app"
        ),
        "java_class" => ext == "class",
        "wasm" => ext == "wasm",
        "sqlite" => matches!(ext.as_str(), "db" | "sqlite" | "sqlite3"),
        "pcap" => matches!(ext.as_str(), "pcap" | "cap"),
        "pcapng" => ext == "pcapng",
        "wav" => ext == "wav",
        "mp3" => ext == "mp3",
        "flac" => ext == "flac",
        "ogg" => matches!(ext.as_str(), "ogg" | "oga" | "ogv"),
        "mp4" => matches!(ext.as_str(), "mp4" | "m4v" | "m4a"),
        "html" => matches!(ext.as_str(), "html" | "htm"),
        "xml" => matches!(ext.as_str(), "xml" | "conf"),
        "svg" => ext == "svg",
        "json" => ext == "json",
        _ => true,
    };
    if !matches_ext && primary.confidence >= 85 {
        Some(format!(
            "Extension '.{ext}' does not match detected format '{}' ({})",
            primary.label, primary.id
        ))
    } else {
        None
    }
}

fn extension_lower(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Returns true if the sample is valid UTF-8 (or mostly ASCII printable) with very few control chars.
#[must_use]
pub fn is_mostly_printable_utf8(sample: &[u8]) -> bool {
    if sample.is_empty() {
        return false;
    }
    if sample.contains(&0) {
        return false;
    }
    let text = match std::str::from_utf8(sample) {
        Ok(s) => s,
        Err(e) if e.valid_up_to() + 3 >= sample.len() => {
            // Allow truncated multibyte UTF-8 at sample cutoff boundary.
            std::str::from_utf8(&sample[..e.valid_up_to()]).unwrap_or("")
        }
        Err(_) => return false,
    };
    if text.is_empty() {
        return false;
    }
    let mut bad = 0usize;
    let mut total = 0usize;
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        total += 1;
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            // Allow well-formed ANSI CSI escape sequences (e.g. `\x1b[31m`) in text files.
            let mut look = chars.clone();
            let _ = look.next(); // '['
            let mut valid_csi = false;
            for _ in 0..16 {
                match look.next() {
                    Some(c) if ('@'..='~').contains(&c) => {
                        valid_csi = true;
                        break;
                    }
                    Some(c) if ('0'..='?').contains(&c) || (' '..='/').contains(&c) => {}
                    _ => break,
                }
            }
            if valid_csi {
                let _ = chars.next(); // consume '['
                for esc in chars.by_ref() {
                    if ('@'..='~').contains(&esc) {
                        break;
                    }
                }
                continue;
            }
        }
        if ch.is_control() && !matches!(ch, '\n' | '\r' | '\t') {
            bad += 1;
        }
    }
    bad * 20 <= total
}

fn memmem(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn strip_leading_markup_comments(mut s: &str) -> &str {
    for _ in 0..32 {
        s = s.trim_start();
        let Some(rest) = s.strip_prefix("<!--") else {
            break;
        };
        let Some(end) = rest.find("-->") else {
            break;
        };
        s = &rest[end + 3..];
    }
    s.trim_start()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identifies_png_and_extension_mismatch() {
        let png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR";
        let id = identify(png, "notes.txt");
        assert_eq!(id.primary.id, "png");
        assert!(id.extension_mismatch.is_some());
    }

    #[test]
    fn identifies_empty_gracefully() {
        let id = identify(b"", "empty.bin");
        assert_eq!(id.primary.id, "empty");
    }

    #[test]
    fn identifies_elf_pdf_gzip_sqlite() {
        assert_eq!(identify(b"\x7FELF\x02\x01\x01\x00", "a").primary.id, "elf");
        assert_eq!(identify(b"%PDF-1.7\n", "a.pdf").primary.id, "pdf");
        assert_eq!(
            identify(&[0x1F, 0x8B, 0x08, 0x00], "a.gz").primary.id,
            "gzip"
        );
        assert_eq!(
            identify(b"SQLite format 3\x00\x10\x00", "a.db").primary.id,
            "sqlite"
        );
    }

    #[test]
    fn identifies_shell_shebang() {
        let id = identify(b"#!/usr/bin/env bash\necho hi\n", "run");
        assert_eq!(id.primary.id, "shell");
        let wish = identify(b"#!/usr/bin/wish\nputs hi\n", "gui.tcl");
        assert_ne!(wish.primary.id, "shell");
    }

    #[test]
    fn detects_disguised_macho_and_wasm() {
        let macho = identify(b"\xCF\xFA\xED\xFE\x07\x00\x00\x01", "photo.jpg");
        assert_eq!(macho.primary.id, "macho");
        assert_eq!(macho.primary.category, FormatCategory::Executable);
        assert!(macho.extension_mismatch.is_some());

        let wasm = identify(b"\x00asm\x01\x00\x00\x00", "invoice.pdf");
        assert_eq!(wasm.primary.id, "wasm");
        assert_eq!(wasm.primary.category, FormatCategory::Executable);
        assert!(wasm.extension_mismatch.is_some());
    }

    #[test]
    fn valid_odt_and_svg_are_not_polyglot() {
        let mut odt = b"PK\x03\x04\x14\x00\x00\x00\x00\x00".to_vec();
        odt.extend_from_slice(b"mimetypeapplication/vnd.oasis.opendocument.text");
        let odt_id = identify(&odt, "doc.odt");
        assert_eq!(odt_id.primary.id, "odt");
        assert!(!odt_id.is_polyglot);
        assert!(odt_id.extension_mismatch.is_none());

        let svg = b"<?xml version=\"1.0\" encoding=\"UTF-8\"?><svg xmlns=\"http://www.w3.org/2000/svg\"></svg>";
        let svg_id = identify(svg, "icon.svg");
        assert_eq!(svg_id.primary.id, "svg");
        assert!(!svg_id.is_polyglot);
        assert!(svg_id.extension_mismatch.is_none());

        let xml_conf =
            b"<?xml version=\"1.0\"?><fontconfig><alias><family>sans</family></alias></fontconfig>";
        let conf_id = identify(xml_conf, "60-latin.conf");
        assert!(conf_id.extension_mismatch.is_none());

        let png_conf = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00";
        let png_conf_id = identify(png_conf, "sneaky.conf");
        assert!(png_conf_id.extension_mismatch.is_some());
    }

    #[test]
    fn tightens_ftyp_box_size_and_brand_check() {
        // Invalid box_size (4 < 12) should not match mp4.
        let bad = b"\x00\x00\x00\x04ftypisom";
        assert_ne!(identify(bad, "x.bin").primary.id, "mp4");
        // Valid box_size and ASCII brand matches mp4.
        let good = b"\x00\x00\x00\x18ftypisom\x00\x00\x02\x00";
        assert_eq!(identify(good, "x.mp4").primary.id, "mp4");
    }

    #[test]
    fn detects_xml_html_with_leading_comments_and_deflated_epub() {
        let xml = b"<!-- Apache License -->\n<assembly><id>src</id></assembly>\n";
        assert_eq!(identify(xml, "assembly.xml").primary.id, "xml");

        let html =
            b"<!-- License header -->\n<!-- Second comment -->\n<html><body>Hi</body></html>";
        assert_eq!(identify(html, "overview.html").primary.id, "html");

        let unclosed = b"<!-- unclosed comment\n<html>";
        assert_ne!(identify(unclosed, "broken.txt").primary.id, "html");

        let mut epub = b"PK\x03\x04\x14\x00\x00\x00\x08\x00".to_vec();
        epub.extend_from_slice(b"META-INF/container.xml");
        assert_eq!(identify(&epub, "book.epub").primary.id, "epub");
    }

    #[test]
    fn recognizes_camera_raw_extensions_and_bigtiff_without_mismatch() {
        let tiff_le = b"II*\x00\x08\x00\x00\x00";
        for name in ["photo.cr2", "photo.dng", "photo.nef", "photo.arw"] {
            let ident = identify(tiff_le, name);
            assert_eq!(ident.primary.id, "tiff", "{name}");
            assert!(
                ident.extension_mismatch.is_none(),
                "{name} should not trigger extension mismatch: {:?}",
                ident.extension_mismatch
            );
        }
        let bigtiff_le = b"II+\x00\x08\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00\x00";
        let ident = identify(bigtiff_le, "raw.dng");
        assert_eq!(ident.primary.id, "tiff");
        assert!(ident.extension_mismatch.is_none());
        let bigtiff_be = b"MM\x00+\x00\x08\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10";
        assert_eq!(identify(bigtiff_be, "raw.tif").primary.id, "tiff");
    }

    #[test]
    fn recognizes_tbz_extension_and_offset_pdf_header() {
        let bz2 = b"BZh91AY&SY";
        let ident = identify(bz2, "archive.tbz");
        assert_eq!(ident.primary.id, "bzip2");
        assert!(ident.extension_mismatch.is_none());

        let mut pdf = vec![b' '; 64];
        pdf.extend_from_slice(b"%PDF-2.0\n%%EOF");
        let pdf_ident = identify(&pdf, "offset.pdf");
        assert_eq!(pdf_ident.primary.id, "pdf");
        assert!(pdf_ident.extension_mismatch.is_none());
    }

    #[test]
    fn classifies_short_text_with_ansi_escapes_as_text() {
        let ansi = b"\x1b[31mRED\x1b[0m plain text\n";
        assert!(is_mostly_printable_utf8(ansi));
        let ident = identify(ansi, "ansi_escape.txt");
        assert_eq!(ident.primary.id, "text");

        // Bare/malformed ESC sequences mixed with control chars must remain binary.
        let bin = b"\x1b\x01\x02\x03\x04\x05\x06\x07abc";
        assert!(!is_mostly_printable_utf8(bin));
    }
}
