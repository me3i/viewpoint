use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};

/// Unique identifier for an artifact inside an investigation.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ArtifactId(pub String);

impl fmt::Display for ArtifactId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// High-level format families.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatCategory {
    Image,
    Document,
    Archive,
    Executable,
    Network,
    Media,
    Data,
    Code,
    Text,
    Binary,
    Unknown,
}

impl fmt::Display for FormatCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Image => "image",
            Self::Document => "document",
            Self::Archive => "archive",
            Self::Executable => "executable",
            Self::Network => "network",
            Self::Media => "media",
            Self::Data => "data",
            Self::Code => "code",
            Self::Text => "text",
            Self::Binary => "binary",
            Self::Unknown => "unknown",
        };
        f.write_str(s)
    }
}

/// A single format identification hypothesis.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FormatDetection {
    pub id: String,
    pub label: String,
    pub mime: String,
    pub category: FormatCategory,
    /// Confidence in range 0..=100.
    pub confidence: u8,
    pub evidence: String,
}

/// Result of universal identification for an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Identification {
    pub primary: FormatDetection,
    pub alternatives: Vec<FormatDetection>,
    pub extension_mismatch: Option<String>,
    pub is_polyglot: bool,
}

/// Cryptographic and checksum digests computed for an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hashes {
    pub crc32: String,
    pub md5: String,
    pub sha1: String,
    pub sha256: String,
    pub sha512: String,
    #[serde(default)]
    pub sha3_256: String,
    #[serde(default)]
    pub blake2b_256: String,
    #[serde(default)]
    pub blake3: String,
}

/// One window inside an entropy map.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyBlock {
    pub offset: u64,
    pub len: usize,
    pub entropy: f64,
}

/// Summary entropy profile for an artifact.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EntropyProfile {
    pub overall: f64,
    pub min_block: f64,
    pub max_block: f64,
    pub high_entropy_blocks: usize,
    pub block_size: usize,
    pub classification: String,
    pub blocks: Vec<EntropyBlock>,
}

/// Encoding of an extracted printable string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
    Utf16Be,
}

/// Printable string discovered inside binary or text data.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StringHit {
    pub offset: u64,
    pub encoding: StringEncoding,
    pub value: String,
}

/// Indicator extracted from strings or structured fields.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Indicator {
    pub kind: String,
    pub value: String,
    pub offset: Option<u64>,
}

/// Key/value metadata observation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MetadataEntry {
    pub group: String,
    pub key: String,
    pub value: String,
    pub offset: Option<u64>,
}

/// Structural region (chunk, segment, section, header, trailer, embedded object).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructureNode {
    pub name: String,
    pub offset: u64,
    pub size: u64,
    pub detail: String,
    pub status: Option<String>,
    #[serde(default)]
    pub children: Vec<StructureNode>,
}

/// Provenance transformation step from parent artifact to child artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransformationStep {
    pub method: String,
    pub detail: String,
    pub offset: Option<u64>,
    pub length: Option<u64>,
}

/// Severity of a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        };
        f.write_str(s)
    }
}

/// Confidence level of a finding or candidate decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Tentative,
    Low,
    Medium,
    High,
    Confirmed,
}

impl fmt::Display for Confidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Tentative => "tentative",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Confirmed => "confirmed",
        };
        f.write_str(s)
    }
}

/// Evidence classification mandated by SPEC section 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceStatus {
    Confirmed,
    Extracted,
    Decoded,
    Probable,
    Heuristic,
    Unresolved,
}

impl fmt::Display for EvidenceStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Confirmed => "confirmed",
            Self::Extracted => "extracted",
            Self::Decoded => "decoded",
            Self::Probable => "probable",
            Self::Heuristic => "heuristic",
            Self::Unresolved => "unresolved",
        };
        f.write_str(s)
    }
}

/// A correlated forensic finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub id: String,
    pub artifact_id: ArtifactId,
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: EvidenceStatus,
    pub description: String,
    pub evidence: String,
    pub offset: Option<u64>,
    pub extraction_ref: Option<ArtifactId>,
    pub analyzer: String,
}

/// Something that could not be analyzed, decoded, opened, or finished, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnresolvedItem {
    pub artifact_id: ArtifactId,
    pub analyzer: String,
    pub reason: String,
    pub offset: Option<u64>,
    pub limit_hit: bool,
}

/// Record of an analyzer run on an artifact.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnalysisRun {
    pub artifact_id: ArtifactId,
    pub analyzer: String,
    pub duration_ms: u64,
    pub findings_count: usize,
    pub extracted_count: usize,
    pub status: String,
}

/// Full record for a single artifact (root or extracted/decoded child).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ArtifactRecord {
    pub id: ArtifactId,
    pub parent_id: Option<ArtifactId>,
    pub name: String,
    pub origin_path: Option<String>,
    pub size: u64,
    pub depth: usize,
    pub hashes: Hashes,
    pub identification: Identification,
    pub entropy: EntropyProfile,
    pub transformation_chain: Vec<TransformationStep>,
    pub metadata: Vec<MetadataEntry>,
    pub structure: Vec<StructureNode>,
    pub strings_count: usize,
    pub sample_strings: Vec<StringHit>,
    pub indicators: Vec<Indicator>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text_preview: Option<String>,
    /// Optional raw bytes retained in memory for saving when `--out` is used.
    /// Excluded from JSON serialization to keep reports compact.
    #[serde(skip)]
    pub retained_bytes: Option<Vec<u8>>,
}

/// High-level narrative summary answering the four SPEC questions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SummaryAnswer {
    pub what_is_this: String,
    pub what_is_inside: Vec<String>,
    pub what_is_suspicious: Vec<String>,
    pub what_could_not_be_opened: Vec<String>,
}

/// One chronologically sorted timestamp aggregated across an investigation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimelineEntry {
    pub timestamp: String,
    pub source: String,
    pub artifact_id: ArtifactId,
    pub artifact_name: String,
    pub label: String,
    pub offset: Option<u64>,
}

/// Top-level investigation output.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvestigationReport {
    pub version: String,
    pub mode: InvestigationMode,
    pub started_at: String,
    pub finished_at: String,
    pub duration_ms: u64,
    pub root_name: String,
    pub root_path: Option<String>,
    pub limits_used: Limits,
    pub limits_hit: Vec<String>,
    pub summary: SummaryAnswer,
    pub artifacts: Vec<ArtifactRecord>,
    pub findings: Vec<Finding>,
    pub unresolved: Vec<UnresolvedItem>,
    pub analyses_run: Vec<AnalysisRun>,
    pub stats: BTreeMap<String, usize>,
    #[serde(default)]
    pub timeline: Vec<TimelineEntry>,
}

/// Investigation mode (`default` vs `--deep`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InvestigationMode {
    Default,
    Deep,
}

impl fmt::Display for InvestigationMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Default => f.write_str("default"),
            Self::Deep => f.write_str("deep"),
        }
    }
}

/// Resource limits derived from mode and host hardware.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Limits {
    pub max_depth: usize,
    pub max_artifacts: usize,
    pub max_artifact_bytes: u64,
    pub max_total_extracted_bytes: u64,
    pub max_decode_chain: usize,
    pub max_strings_per_artifact: usize,
    pub max_time_ms: u64,
}

impl Limits {
    /// Choose safe defaults bounded by host memory/cores.
    #[must_use]
    pub fn for_mode(mode: InvestigationMode) -> Self {
        let cores = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(2);
        match mode {
            InvestigationMode::Default => Self {
                max_depth: 6,
                max_artifacts: 128,
                max_artifact_bytes: 64 * 1024 * 1024,
                max_total_extracted_bytes: 128 * 1024 * 1024,
                max_decode_chain: 5,
                max_strings_per_artifact: 400,
                max_time_ms: (30_000 + (cores as u64 * 2_000)).min(60_000),
            },
            InvestigationMode::Deep => Self {
                max_depth: 12,
                max_artifacts: 512,
                max_artifact_bytes: 128 * 1024 * 1024,
                max_total_extracted_bytes: 512 * 1024 * 1024,
                max_decode_chain: 10,
                max_strings_per_artifact: 1_500,
                max_time_ms: (120_000 + (cores as u64 * 10_000)).min(300_000),
            },
        }
    }

    #[must_use]
    pub fn max_duration(&self) -> Duration {
        Duration::from_millis(self.max_time_ms)
    }
}

/// Child artifact emitted by an analyzer for recursive feeding into the engine.
#[derive(Debug, Clone)]
pub struct ExtractedArtifact {
    pub name: String,
    pub data: Vec<u8>,
    pub step: TransformationStep,
    pub is_decode_step: bool,
}

/// Output produced by a single analyzer invocation.
#[derive(Debug, Default)]
pub struct AnalyzerOutput {
    pub metadata: Vec<MetadataEntry>,
    pub structure: Vec<StructureNode>,
    pub indicators: Vec<Indicator>,
    pub findings: Vec<FindingDraft>,
    pub extracted: Vec<ExtractedArtifact>,
    pub unresolved: Vec<UnresolvedDraft>,
    pub text_preview: Option<String>,
}

/// Finding emitted by an analyzer before engine ID assignment.
#[derive(Debug, Clone)]
pub struct FindingDraft {
    pub title: String,
    pub category: String,
    pub severity: Severity,
    pub confidence: Confidence,
    pub status: EvidenceStatus,
    pub description: String,
    pub evidence: String,
    pub offset: Option<u64>,
    pub extraction_hint: Option<String>,
}

/// Unresolved item emitted by an analyzer before engine attachment.
#[derive(Debug, Clone)]
pub struct UnresolvedDraft {
    pub reason: String,
    pub offset: Option<u64>,
    pub limit_hit: bool,
}

/// Progress update emitted during investigation (consumed by TUI/CLI).
#[derive(Debug, Clone)]
pub struct ProgressEvent {
    pub artifacts_done: usize,
    pub artifacts_queued: usize,
    pub findings_count: usize,
    pub current_artifact: String,
    pub current_analyzer: String,
    pub elapsed_ms: u64,
}

/// Returns `true` only for analyzer stages that can be genuinely slow on real files
/// (disk images, large EVTX/registry hives, large PCAP reassembly, large archives, memory dumps).
#[must_use]
pub fn is_slow_progress_stage(analyzer: &str) -> bool {
    matches!(
        analyzer,
        "iso9660"
            | "fat"
            | "ntfs"
            | "vhd"
            | "mbr"
            | "evtx"
            | "registry"
            | "network"
            | "archive"
            | "memory_dump"
    )
}

/// Format a calm, single-line progress status for slow operations.
#[must_use]
pub fn format_progress_line(ev: &ProgressEvent, frame: usize, ascii_only: bool) -> String {
    const ASCII_SPIN: [char; 4] = ['|', '/', '-', '\\'];
    const BRAILLE_SPIN: [char; 10] = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    let ch = if ascii_only {
        ASCII_SPIN[frame % ASCII_SPIN.len()]
    } else {
        BRAILLE_SPIN[frame % BRAILLE_SPIN.len()]
    };
    let secs = (ev.elapsed_ms as f64) / 1000.0;
    let total = ev.artifacts_done.saturating_add(ev.artifacts_queued).max(1);
    format!(
        "{ch} Analyzing [{}] ({}/{total}) · {secs:.1}s",
        ev.current_analyzer, ev.artifacts_done
    )
}
