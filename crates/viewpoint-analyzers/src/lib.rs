//! Format, decoding, discovery, and forensic analyzers for VIEWPOINT.

pub mod decode;
pub mod discovery;
pub mod jpeg;
pub mod png;

use viewpoint_core::{AnalyzerRegistry, Engine};

/// Build the default Stage 1 analyzer registry with all safe automatic analyzers enabled.
#[must_use]
pub fn default_registry() -> AnalyzerRegistry {
    let mut registry = AnalyzerRegistry::new();
    registry.register(png::PngAnalyzer);
    registry.register(jpeg::JpegAnalyzer);
    registry.register(discovery::DiscoveryAnalyzer);
    registry.register(decode::DecodeAnalyzer);
    registry
}

/// Construct a ready-to-run `Engine` with all registered analyzers.
#[must_use]
pub fn default_engine() -> Engine {
    Engine::new(default_registry())
}
