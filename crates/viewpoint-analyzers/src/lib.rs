//! Format, decoding, discovery, and forensic analyzers for VIEWPOINT.

#![forbid(unsafe_code)]

pub mod apk;
pub mod archive;
pub mod archive_ext;
pub mod audio_forensics;
pub mod binary;
pub mod binary_ext;
pub mod browser;
pub mod certs;
pub mod crack;
pub mod crypto;
pub mod decode;
pub mod discovery;
pub mod disk;
pub mod document;
pub mod eml;
pub mod image_ext;
pub mod image_meta;
pub mod jpeg;
pub mod jpeg_forensics;
pub mod lnk;
pub mod media;
pub mod memory;
pub mod network;
pub mod office_vba;
pub mod pdf;
pub mod png;
pub mod puzzle;
pub mod rtf;
pub mod script;
pub mod sqlite;
pub mod sstv;
pub mod windows;
pub mod yara_rules;
mod zip_aes;

use viewpoint_core::{AnalyzerRegistry, Engine};

/// Build the default analyzer registry with all safe automatic analyzers enabled.
#[must_use]
pub fn default_registry() -> AnalyzerRegistry {
    let mut registry = AnalyzerRegistry::new();
    registry.register(png::PngAnalyzer);
    registry.register(jpeg::JpegAnalyzer);
    registry.register(image_ext::ExtendedImageAnalyzer);
    registry.register(archive::ArchiveAnalyzer);
    registry.register(apk::ApkAnalyzer);
    registry.register(disk::Iso9660Analyzer);
    registry.register(disk::FatAnalyzer);
    registry.register(disk::NtfsAnalyzer);
    registry.register(disk::VhdAnalyzer);
    registry.register(disk::MbrAnalyzer);
    registry.register(binary::BinaryAnalyzer);
    registry.register(pdf::PdfAnalyzer);
    registry.register(rtf::RtfAnalyzer);
    registry.register(document::DocumentAnalyzer);
    registry.register(eml::EmlAnalyzer);
    registry.register(office_vba::OleOfficeAnalyzer);
    registry.register(lnk::LnkAnalyzer);
    registry.register(windows::RegistryHiveAnalyzer);
    registry.register(windows::EvtxAnalyzer);
    registry.register(windows::PrefetchAnalyzer);
    registry.register(windows::RecycleBinAnalyzer);
    registry.register(memory::MemoryDumpAnalyzer);
    registry.register(network::NetworkAnalyzer);
    registry.register(media::MediaAnalyzer);
    registry.register(sqlite::SqliteAnalyzer);
    registry.register(browser::BrowserSqliteAnalyzer);
    registry.register(script::ScriptAnalyzer);
    registry.register(crypto::CryptoAnalyzer);
    registry.register(certs::CertAndKeyAnalyzer);
    registry.register(puzzle::PuzzleAnalyzer);
    registry.register(discovery::DiscoveryAnalyzer);
    registry.register(decode::DecodeAnalyzer);
    registry.register(yara_rules::YaraAnalyzer);
    registry
}

/// Construct a ready-to-run `Engine` with all registered analyzers.
#[must_use]
pub fn default_engine() -> Engine {
    Engine::new(default_registry())
        .with_post_processor(Box::new(crypto::auto_decrypt_openssl_salted))
}
