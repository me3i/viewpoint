//! Shared types for the VIEWPOINT offline password-recovery engine.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64};
use std::sync::{Arc, Mutex};

use crate::crack::session::CrackSession;

/// Supported encrypted container formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrackFormat {
    Zip,
    SevenZip,
    Pdf,
    Office,
}

impl CrackFormat {
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            Self::Zip => "ZIP",
            Self::SevenZip => "7z",
            Self::Pdf => "PDF",
            Self::Office => "Office",
        }
    }
}

/// Summary metadata about an extracted encryption target.
#[derive(Debug, Clone)]
pub struct CrackTargetInfo {
    pub format: CrackFormat,
    /// Short human-readable cipher description (e.g., "ZipCrypto", "WinZip AES-256",
    /// "7zAES (2^19 SHA-256 rounds)", "PDF R6 AES-256", "Office Agile AES-256 / SHA-512").
    pub cipher: String,
    /// Whether this target can be attempted by VIEWPOINT right now.
    pub supported: bool,
    /// If `supported` is `false`, honest explanation of why it cannot be attempted.
    pub unsupported_reason: Option<String>,
}

/// Attack mode chosen inside the TUI CRACK screen.
#[derive(Debug, Clone)]
pub enum CrackMode {
    /// Dictionary wordlist file with built-in JtR-style mangling rules.
    Wordlist {
        path: PathBuf,
        apply_rules: bool,
        /// Optional user-supplied `.rule` file parsed via [`crate::crack::RuleChain`].
        rule_file: Option<PathBuf>,
        /// When `true`, train a [`crate::crack::MarkovModel`] on a sample of the
        /// wordlist and rank each word's variants so likelier guesses run first.
        use_markov: bool,
    },
    /// Mask / brute-force mode.
    ///
    /// If `pattern` is non-empty, JtR-style tokens are parsed:
    /// `?l` (a-z), `?u` (A-Z), `?d` (0-9), `?s` (ASCII symbols),
    /// `?a` (printable ASCII 0x20..=0x7e), `?c` (user `charset`),
    /// `??` (literal `?`), any other byte is literal.
    /// If `pattern` is empty, generates all strings of length `1..=max_length`
    /// drawn from `charset` (defaulting to lowercase+digits if empty).
    Mask {
        charset: String,
        pattern: String,
        max_length: usize,
    },
    /// Combinator attack joining words from `left_path` and `right_path` with `separator`.
    Combinator {
        left_path: PathBuf,
        right_path: PathBuf,
        separator: String,
    },
    /// Hybrid attack combining each word from `wordlist_path` with a [`crate::crack::MaskSpec`]
    /// suffix (`prepend = false`) or prefix (`prepend = true`).
    Hybrid {
        wordlist_path: PathBuf,
        pattern: String,
        prepend: bool,
    },
    /// Case-context dictionary attack harvesting candidate passphrases directly from
    /// extracted strings, metadata, filenames, and indicators of the current investigation.
    Context {
        strings: Vec<String>,
        apply_rules: bool,
    },
}

/// Full configuration for launching a crack job.
#[derive(Debug, Clone)]
pub struct CrackConfig {
    pub mode: CrackMode,
    /// Optional thread cap; `None` uses all available CPU cores.
    pub threads: Option<usize>,
    /// Optional SHA-256 hex digest of the target artifact (binds saved sessions).
    pub target_sha256: Option<String>,
    /// Optional checkpoint to resume from (wordlist offset or mask index).
    pub resume_from: Option<CrackSession>,
}

/// Live telemetry snapshot read by the TUI loop.
#[derive(Debug, Clone)]
pub struct CrackSnapshot {
    pub attempts: u64,
    pub total_estimate: Option<u64>,
    pub attempts_per_sec: f64,
    pub elapsed_secs: f64,
    pub eta_secs: Option<f64>,
    pub state: CrackState,
}

/// Lifecycle state of a running crack job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrackState {
    Running,
    Found(String),
    Exhausted,
    Cancelled,
    Failed(String),
}

#[derive(Debug, Clone)]
pub(crate) enum SessionJobSpec {
    Wordlist {
        path: PathBuf,
        apply_rules: bool,
    },
    Mask {
        charset: String,
        pattern: String,
        max_length: usize,
    },
    NonResumable,
}

/// Thread-safe handle returned when spawning a crack job.
pub struct CrackHandle {
    pub(crate) cancel: Arc<AtomicBool>,
    pub(crate) attempts: Arc<AtomicU64>,
    pub(crate) total_estimate: Option<u64>,
    pub(crate) log_rx: std::sync::mpsc::Receiver<String>,
    pub(crate) outcome_rx: std::sync::mpsc::Receiver<CrackState>,
    pub(crate) started_at: std::time::Instant,
    pub(crate) prior_elapsed_secs: f64,
    pub(crate) finished: Option<CrackState>,
    pub(crate) finished_elapsed: Option<f64>,
    pub(crate) worker: Option<std::thread::JoinHandle<()>>,
    pub(crate) target_sha256: Option<String>,
    pub(crate) job_spec: SessionJobSpec,
    pub(crate) wordlist_line_offset: Arc<AtomicU64>,
    pub(crate) wordlist_byte_offset: Arc<AtomicU64>,
    pub(crate) mask_next_index: Arc<Mutex<u128>>,
}

/// Errors produced when inspecting or extracting an encrypted target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CrackError {
    NotEncrypted,
    UnsupportedCipher(String),
    Malformed(String),
    Io(String),
}

impl std::fmt::Display for CrackError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotEncrypted => f.write_str("file is not encrypted"),
            Self::UnsupportedCipher(msg) => write!(f, "unsupported cipher: {msg}"),
            Self::Malformed(msg) => write!(f, "malformed encryption header: {msg}"),
            Self::Io(msg) => write!(f, "I/O error: {msg}"),
        }
    }
}

impl std::error::Error for CrackError {}

/// Common interface implemented by each format-specific password verifier.
/// Must be `Send + Sync` so every CPU core can verify candidates lock-free.
pub trait PasswordVerifier: Send + Sync {
    fn info(&self) -> &CrackTargetInfo;
    /// Return `true` iff `password` is verified to unlock the artifact.
    fn verify(&self, password: &str) -> bool;
}
