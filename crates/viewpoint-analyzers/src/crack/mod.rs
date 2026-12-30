//! Offline, pure-Rust password-recovery engine for encrypted artifacts detected by VIEWPOINT.
//!
//! Supported formats:
//! - **ZIP**: Traditional PKWARE ZipCrypto and WinZip AES-128/192/256 (AE-1/AE-2).
//! - **7z**: 7zAES (SHA-256 + AES-256-CBC), both encrypted headers and encrypted streams.
//! - **PDF**: Standard Security Handler R2/R3/R4 (RC4 & AES-128), R5 (AES-256), and
//!   R6 (AES-256, ISO 32000-2 Algorithm 2.B).
//! - **Office**: ECMA-376 Agile Encryption (AES-CBC + SHA-1/256/384/512), Standard
//!   Encryption (AES-ECB + SHA-1 & RC4 CryptoAPI), and legacy Office 97–2003 RC4.
//!
//! Zero network use, zero bundled wordlists, zero external tools, zero `unsafe`.
//! Designed for local forensic recovery of user-supplied files so VIEWPOINT can
//! decrypt and continue inspecting their contents.

pub mod markov;
pub mod office_crack;
pub mod pdf_crack;
pub mod primitives;
pub mod rules;
pub mod session;
pub mod sevenz_crack;
pub mod types;
pub mod zip_crack;

use std::collections::VecDeque;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TryRecvError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::Instant;

pub use markov::MarkovModel;
pub use office_crack::{OfficeCrackTarget, decrypt_office_package};
pub use pdf_crack::{PdfCrackTarget, decrypt_pdf_streams};
pub use rules::{
    BloomDeduper, MaskSpec, RuleChain, RuleOp, WordDeduper, apply_rule_chains,
    combinator_candidates, context_wordlist_from_strings, estimated_variants_per_word,
    hybrid_wordlist_mask, mangle_word, mangle_word_if,
};
pub use session::{CrackSession, SessionMode};
pub use sevenz_crack::{SevenZipCrackTarget, decrypt_7z_entries};
pub use types::{
    CrackConfig, CrackError, CrackFormat, CrackHandle, CrackMode, CrackSnapshot, CrackState,
    CrackTargetInfo, PasswordVerifier,
};
pub use zip_crack::ZipCrackTarget;

const MAX_WORD_LINE_BYTES: usize = 512;
const LOG_CHANNEL_CAP: usize = 512;
const WORK_QUEUE_BATCHES_PER_THREAD: usize = 4;
/// Maximum number of rule lines loaded from a user-supplied `.rule` file.
pub const MAX_RULE_LINES: usize = 4096;
/// Maximum wordlist lines sampled when training a runtime Markov model.
const MAX_MARKOV_TRAIN_LINES: usize = 50_000;
/// Maximum generated candidates for Combinator, Hybrid, and Context modes.
const MAX_GENERATED_CANDIDATES: usize = 2_000_000;
/// Fixed Bloom filter fallback size (16 MiB) once `WordDeduper` reaches 64 MiB.
const BLOOM_FALLBACK_BYTES: usize = 16 * 1024 * 1024;
/// Maximum base words loaded into memory for Combinator/Hybrid generators.
const MAX_LOADED_WORDS: usize = 50_000;

/// Compute the default per-target session file path under `XDG_DATA_HOME`
/// (or `$HOME/.local/share/viewpoint/sessions`, falling back to temp dir).
#[must_use]
pub fn default_session_path(target_sha256: &str) -> std::path::PathBuf {
    let prefix: String = target_sha256
        .chars()
        .filter(char::is_ascii_hexdigit)
        .take(16)
        .collect();
    let name = if prefix.is_empty() {
        "session.json".to_string()
    } else {
        format!("{prefix}.session.json")
    };
    let base = std::env::var_os("XDG_DATA_HOME")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|h| std::path::PathBuf::from(h).join(".local/share"))
        })
        .unwrap_or_else(std::env::temp_dir);
    base.join("viewpoint").join("sessions").join(name)
}

/// Load and parse a user-supplied `.rule` file into bounded [`RuleChain`]s.
/// Empty lines and lines starting with `#` are skipped.
pub fn load_rule_file(path: &std::path::Path) -> Result<Vec<RuleChain>, String> {
    let file = File::open(path)
        .map_err(|e| format!("failed to open rule file '{}': {e}", path.display()))?;
    let reader = BufReader::new(file);
    let mut chains = Vec::new();
    for (idx, line_res) in reader.lines().enumerate() {
        let line =
            line_res.map_err(|e| format!("failed to read rule file line {}: {e}", idx + 1))?;
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let chain = RuleChain::parse_rule_line(trimmed)
            .map_err(|e| format!("rule file line {}: {e}", idx + 1))?;
        chains.push(chain);
        if chains.len() >= MAX_RULE_LINES {
            break;
        }
    }
    if chains.is_empty() {
        return Err("rule file contains no valid rules".to_string());
    }
    Ok(chains)
}

impl CrackHandle {
    /// Build a deterministic [`CrackSession`] checkpoint from the current cursor.
    /// Returns `None` if no target SHA-256 was supplied in [`CrackConfig`].
    #[must_use]
    pub fn snapshot_session(&self) -> Option<CrackSession> {
        let target_sha256 = self.target_sha256.clone()?;
        let attempts = self.attempts.load(Ordering::Relaxed);
        let elapsed_secs = self
            .finished_elapsed
            .unwrap_or_else(|| self.started_at.elapsed().as_secs_f64())
            + self.prior_elapsed_secs;
        let mode = match &self.job_spec {
            types::SessionJobSpec::Wordlist { path, apply_rules } => SessionMode::Wordlist {
                path: path.clone(),
                apply_rules: *apply_rules,
                line_offset: self.wordlist_line_offset.load(Ordering::Acquire),
                byte_offset: self.wordlist_byte_offset.load(Ordering::Acquire),
            },
            types::SessionJobSpec::Mask {
                charset,
                pattern,
                max_length,
            } => {
                let next_idx = match self.mask_next_index.lock() {
                    Ok(g) => *g,
                    Err(p) => *p.into_inner(),
                };
                SessionMode::Mask {
                    charset: charset.clone(),
                    pattern: pattern.clone(),
                    max_length: *max_length,
                    next_index: next_idx.to_string(),
                }
            }
            types::SessionJobSpec::NonResumable => return None,
        };
        Some(CrackSession {
            version: session::SESSION_VERSION,
            target_sha256,
            mode,
            attempts,
            elapsed_secs,
        })
    }

    /// Persist a [`CrackSession`] checkpoint to `path` (creating parent directories).
    pub fn save_session(&self, path: &std::path::Path) -> Result<CrackSession, String> {
        let session = self
            .snapshot_session()
            .ok_or_else(|| "cannot save session without target_sha256".to_string())?;
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("failed to create session directory: {e}"))?;
        }
        session.save_to_path(path)?;
        Ok(session)
    }

    /// Request immediate cooperative cancellation of all worker threads.
    pub fn cancel(&self) {
        self.cancel.store(true, Ordering::Release);
    }

    /// Return `true` if the job has reached a terminal state.
    #[must_use]
    pub fn is_finished(&self) -> bool {
        self.finished.is_some()
    }

    /// Drain newly recorded failed-attempt passwords (non-blocking).
    /// Returns an empty vector once the job has stopped (including on success)
    /// so no further lines are logged after a winning password is found.
    pub fn drain_logs(&mut self, max_items: usize) -> Vec<String> {
        let mut out = Vec::new();
        if self.finished.is_some() {
            // Drain any stale queued failures silently once finished.
            while self.log_rx.try_recv().is_ok() {}
            return out;
        }
        for _ in 0..max_items {
            match self.log_rx.try_recv() {
                Ok(pw) => out.push(pw),
                Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
            }
        }
        out
    }

    /// Poll for completion and return the current live telemetry snapshot.
    pub fn poll(&mut self) -> CrackSnapshot {
        if self.finished.is_none() {
            match self.outcome_rx.try_recv() {
                Ok(state) => {
                    self.finished_elapsed = Some(self.started_at.elapsed().as_secs_f64());
                    self.finished = Some(state);
                    // Discard any remaining failed attempts buffered after success.
                    while self.log_rx.try_recv().is_ok() {}
                    if let Some(worker) = self.worker.take() {
                        let _ = worker.join();
                    }
                }
                Err(TryRecvError::Disconnected) => {
                    self.finished_elapsed = Some(self.started_at.elapsed().as_secs_f64());
                    self.finished = Some(if self.cancel.load(Ordering::Acquire) {
                        CrackState::Cancelled
                    } else {
                        CrackState::Exhausted
                    });
                    if let Some(worker) = self.worker.take() {
                        let _ = worker.join();
                    }
                }
                Err(TryRecvError::Empty) => {}
            }
        }

        let attempts = self.attempts.load(Ordering::Relaxed);
        let elapsed_secs = self
            .finished_elapsed
            .unwrap_or_else(|| self.started_at.elapsed().as_secs_f64())
            + self.prior_elapsed_secs;
        let attempts_per_sec = if elapsed_secs > 0.000_1 {
            attempts as f64 / elapsed_secs
        } else {
            0.0
        };
        let eta_secs = match (self.total_estimate, &self.finished) {
            (Some(total), None) if attempts_per_sec > 0.0 && total > attempts => {
                Some((total - attempts) as f64 / attempts_per_sec)
            }
            _ => None,
        };

        CrackSnapshot {
            attempts,
            total_estimate: self.total_estimate,
            attempts_per_sec,
            elapsed_secs,
            eta_secs,
            state: self.finished.clone().unwrap_or(CrackState::Running),
        }
    }

    /// Block until the job finishes and return the final `CrackSnapshot`.
    pub fn wait(&mut self) -> CrackSnapshot {
        if self.finished.is_none() {
            if let Ok(state) = self.outcome_rx.recv() {
                self.finished_elapsed = Some(self.started_at.elapsed().as_secs_f64());
                self.finished = Some(state);
            } else {
                self.finished_elapsed = Some(self.started_at.elapsed().as_secs_f64());
                self.finished = Some(if self.cancel.load(Ordering::Acquire) {
                    CrackState::Cancelled
                } else {
                    CrackState::Exhausted
                });
            }
            while self.log_rx.try_recv().is_ok() {}
            if let Some(worker) = self.worker.take() {
                let _ = worker.join();
            }
        }
        self.poll()
    }
}

impl Drop for CrackHandle {
    fn drop(&mut self) {
        self.cancel.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Inspect raw artifact bytes and extract a format-specific password verifier if encrypted.
pub fn extract_target(data: &[u8]) -> Result<Arc<dyn PasswordVerifier>, CrackError> {
    if data.starts_with(b"%PDF-") {
        let target = PdfCrackTarget::from_bytes(data)?;
        return Ok(Arc::new(target));
    }
    if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        let target = SevenZipCrackTarget::from_bytes(data)?;
        return Ok(Arc::new(target));
    }
    if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        let target = OfficeCrackTarget::from_bytes(data)?;
        return Ok(Arc::new(target));
    }
    if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        let target = ZipCrackTarget::from_bytes(data)?;
        return Ok(Arc::new(target));
    }
    // Check ZIP EOCD fallback for self-extracting or prepended ZIP files.
    if data.len() >= 22 {
        match ZipCrackTarget::from_bytes(data) {
            Ok(target) => return Ok(Arc::new(target)),
            Err(CrackError::UnsupportedCipher(msg)) => {
                return Err(CrackError::UnsupportedCipher(msg));
            }
            Err(_) => {}
        }
    }
    Err(CrackError::NotEncrypted)
}

/// Detect whether raw artifact bytes represent an encrypted file in one of the
/// supported formats (ZIP, 7z, PDF, Office).
///
/// Returns `Some(CrackTargetInfo)` both when the cipher can be attempted (`supported == true`)
/// and when it is detected as encrypted with an unsupported cipher (`supported == false`,
/// with an honest `unsupported_reason`). Returns `None` if not encrypted.
#[must_use]
pub fn detect_crack_info(data: &[u8]) -> Option<CrackTargetInfo> {
    match extract_target(data) {
        Ok(target) => Some(target.info().clone()),
        Err(CrackError::UnsupportedCipher(msg)) => {
            let format = guess_format_from_magic(data)?;
            Some(CrackTargetInfo {
                format,
                cipher: "Unsupported cipher".to_string(),
                supported: false,
                unsupported_reason: Some(msg),
            })
        }
        Err(CrackError::Malformed(msg)) => {
            let format = guess_format_from_magic(data)?;
            // Only surface malformed errors if the file actually has an encryption marker.
            let has_enc_marker = match format {
                CrackFormat::Pdf => memchr::memmem::find(data, b"/Encrypt").is_some(),
                CrackFormat::SevenZip => {
                    memchr::memmem::find(data, &[0x06, 0xF1, 0x07, 0x01]).is_some()
                }
                CrackFormat::Office => memchr::memmem::find(data, b"E\0n\0c\0r\0y\0p\0t").is_some(),
                CrackFormat::Zip => false,
            };
            if has_enc_marker {
                Some(CrackTargetInfo {
                    format,
                    cipher: "Unparseable encryption header".to_string(),
                    supported: false,
                    unsupported_reason: Some(msg),
                })
            } else {
                None
            }
        }
        Err(CrackError::NotEncrypted | CrackError::Io(_)) => None,
    }
}

fn guess_format_from_magic(data: &[u8]) -> Option<CrackFormat> {
    if data.starts_with(b"%PDF-") {
        Some(CrackFormat::Pdf)
    } else if data.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) {
        Some(CrackFormat::SevenZip)
    } else if data.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        Some(CrackFormat::Office)
    } else if data.starts_with(b"PK\x03\x04") || data.starts_with(b"PK\x05\x06") {
        Some(CrackFormat::Zip)
    } else {
        None
    }
}

/// Decrypt an encrypted artifact using the recovered password so VIEWPOINT can
/// continue investigating the decrypted contents as child artifacts.
pub fn decrypt_with_password(
    data: &[u8],
    format: CrackFormat,
    password: &str,
) -> Result<Vec<(String, Vec<u8>)>, String> {
    match format {
        CrackFormat::Zip => crate::archive::extract_encrypted_zip_entries(data, password),
        CrackFormat::SevenZip => sevenz_crack::decrypt_7z_entries(data, password),
        CrackFormat::Pdf => pdf_crack::decrypt_pdf_streams(data, password),
        CrackFormat::Office => office_crack::decrypt_office_package(data, password),
    }
}

/// Spawn a multi-threaded, work-stealing, cancellable password-recovery job.
///
/// Uses all available CPU cores unless `config.threads` specifies an explicit limit.
pub fn spawn_crack_job(
    verifier: Arc<dyn PasswordVerifier>,
    config: CrackConfig,
) -> Result<CrackHandle, CrackError> {
    if !verifier.info().supported {
        let reason = verifier
            .info()
            .unsupported_reason
            .clone()
            .unwrap_or_else(|| "cipher is not supported".to_string());
        return Err(CrackError::UnsupportedCipher(reason));
    }

    let available = thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);
    let num_threads = config
        .threads
        .unwrap_or(available)
        .clamp(1, available.max(1));

    let mut prior_attempts = 0u64;
    let mut prior_elapsed_secs = 0.0f64;
    let mut resume_line = 0u64;
    let mut resume_byte = 0u64;
    let mut resume_mask_idx = 0u128;

    if let Some(ref sess) = config.resume_from {
        sess.validate().map_err(CrackError::Malformed)?;
        if let Some(ref expected) = config.target_sha256 {
            sess.ensure_matches_target(expected)
                .map_err(CrackError::Malformed)?;
        }
        prior_attempts = sess.attempts;
        prior_elapsed_secs = sess.elapsed_secs;
        match &sess.mode {
            SessionMode::Wordlist {
                line_offset,
                byte_offset,
                ..
            } => {
                resume_line = *line_offset;
                resume_byte = *byte_offset;
            }
            SessionMode::Mask { next_index, .. } => {
                resume_mask_idx = next_index.parse::<u128>().unwrap_or(0);
            }
        }
    }

    let cancel = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicU64::new(prior_attempts));
    let wordlist_line_offset = Arc::new(AtomicU64::new(resume_line));
    let wordlist_byte_offset = Arc::new(AtomicU64::new(resume_byte));
    let mask_next_index = Arc::new(Mutex::new(resume_mask_idx));
    let (log_tx, log_rx) = mpsc::sync_channel::<String>(LOG_CHANNEL_CAP);
    let (outcome_tx, outcome_rx) = mpsc::channel::<CrackState>();
    let started_at = Instant::now();

    let (total_estimate, job_spec, worker) = match config.mode {
        CrackMode::Wordlist {
            path,
            apply_rules,
            rule_file,
            use_markov,
        } => {
            if !path.is_file() {
                return Err(CrackError::Io(format!(
                    "wordlist path is not a readable file: {}",
                    path.display()
                )));
            }
            let extra_rules = match &rule_file {
                Some(rp) => Some(load_rule_file(rp).map_err(CrackError::Malformed)?),
                None => None,
            };
            let markov = if use_markov {
                File::open(&path)
                    .ok()
                    .and_then(|f| {
                        MarkovModel::train_from_reader(BufReader::new(f), MAX_MARKOV_TRAIN_LINES)
                            .ok()
                    })
                    .map(Arc::new)
            } else {
                None
            };
            // Quick line count estimate for ETA (capped to avoid stalling on huge files).
            let estimate = estimate_wordlist_total(&path, apply_rules);
            let spec_for_sess = types::SessionJobSpec::Wordlist {
                path: path.clone(),
                apply_rules,
            };
            let cancel_c = Arc::clone(&cancel);
            let attempts_c = Arc::clone(&attempts);
            let line_off_c = Arc::clone(&wordlist_line_offset);
            let byte_off_c = Arc::clone(&wordlist_byte_offset);
            let handle = thread::Builder::new()
                .name("viewpoint-crack".to_string())
                .spawn(move || {
                    run_wordlist_job(
                        verifier,
                        &path,
                        apply_rules,
                        extra_rules,
                        markov,
                        resume_line,
                        resume_byte,
                        line_off_c,
                        byte_off_c,
                        num_threads,
                        cancel_c,
                        attempts_c,
                        log_tx,
                        outcome_tx,
                    );
                })
                .map_err(|e| CrackError::Io(format!("failed to spawn crack coordinator: {e}")))?;
            (estimate, spec_for_sess, handle)
        }
        CrackMode::Mask {
            charset,
            pattern,
            max_length,
        } => {
            let spec =
                MaskSpec::parse(&charset, &pattern, max_length).map_err(CrackError::Malformed)?;
            let total_u128 = spec.total_keyspace();
            let estimate = spec.total_keyspace_u64();
            let chunk_size = choose_mask_chunk_size(verifier.info());
            let spec_for_sess = types::SessionJobSpec::Mask {
                charset,
                pattern,
                max_length,
            };
            let cancel_c = Arc::clone(&cancel);
            let attempts_c = Arc::clone(&attempts);
            let mask_idx_c = Arc::clone(&mask_next_index);
            let handle = thread::Builder::new()
                .name("viewpoint-crack".to_string())
                .spawn(move || {
                    run_mask_job(
                        verifier,
                        spec,
                        total_u128,
                        chunk_size,
                        resume_mask_idx,
                        mask_idx_c,
                        num_threads,
                        cancel_c,
                        attempts_c,
                        log_tx,
                        outcome_tx,
                    );
                })
                .map_err(|e| CrackError::Io(format!("failed to spawn crack coordinator: {e}")))?;
            (estimate, spec_for_sess, handle)
        }
        CrackMode::Combinator {
            left_path,
            right_path,
            separator,
        } => {
            let left = load_word_list(&left_path, MAX_LOADED_WORDS)?;
            let right = load_word_list(&right_path, MAX_LOADED_WORDS)?;
            let candidates =
                combinator_candidates(&left, &right, &separator, MAX_GENERATED_CANDIDATES);
            let estimate = Some(candidates.len() as u64);
            let cancel_c = Arc::clone(&cancel);
            let attempts_c = Arc::clone(&attempts);
            let handle = thread::Builder::new()
                .name("viewpoint-crack-combinator".to_string())
                .spawn(move || {
                    run_candidate_list_job(
                        verifier,
                        candidates,
                        num_threads,
                        cancel_c,
                        attempts_c,
                        log_tx,
                        outcome_tx,
                    );
                })
                .map_err(|e| CrackError::Io(format!("failed to spawn combinator worker: {e}")))?;
            (estimate, types::SessionJobSpec::NonResumable, handle)
        }
        CrackMode::Hybrid {
            wordlist_path,
            pattern,
            prepend,
        } => {
            let words = load_word_list(&wordlist_path, MAX_LOADED_WORDS)?;
            if pattern.is_empty() {
                return Err(CrackError::Malformed(
                    "hybrid mode requires a non-empty mask pattern".to_string(),
                ));
            }
            let candidates =
                hybrid_wordlist_mask(&words, &pattern, prepend, MAX_GENERATED_CANDIDATES);
            if candidates.is_empty() {
                return Err(CrackError::Malformed(format!(
                    "hybrid pattern '{pattern}' produced no valid candidates"
                )));
            }
            let estimate = Some(candidates.len() as u64);
            let cancel_c = Arc::clone(&cancel);
            let attempts_c = Arc::clone(&attempts);
            let handle = thread::Builder::new()
                .name("viewpoint-crack-hybrid".to_string())
                .spawn(move || {
                    run_candidate_list_job(
                        verifier,
                        candidates,
                        num_threads,
                        cancel_c,
                        attempts_c,
                        log_tx,
                        outcome_tx,
                    );
                })
                .map_err(|e| CrackError::Io(format!("failed to spawn hybrid worker: {e}")))?;
            (estimate, types::SessionJobSpec::NonResumable, handle)
        }
        CrackMode::Context {
            strings,
            apply_rules,
        } => {
            let base =
                context_wordlist_from_strings(strings.iter().map(String::as_str), MAX_LOADED_WORDS);
            let mut candidates = Vec::new();
            let mut bloom = BloomDeduper::with_bytes(BLOOM_FALLBACK_BYTES);
            for w in &base {
                if apply_rules {
                    let mut expanded = Vec::new();
                    mangle_word_if(w, true, &mut expanded);
                    for v in expanded {
                        if bloom.insert(&v) {
                            candidates.push(v);
                            if candidates.len() >= MAX_GENERATED_CANDIDATES {
                                break;
                            }
                        }
                    }
                } else if bloom.insert(w) {
                    candidates.push(w.clone());
                }
                if candidates.len() >= MAX_GENERATED_CANDIDATES {
                    break;
                }
            }
            let estimate = Some(candidates.len() as u64);
            let cancel_c = Arc::clone(&cancel);
            let attempts_c = Arc::clone(&attempts);
            let handle = thread::Builder::new()
                .name("viewpoint-crack-context".to_string())
                .spawn(move || {
                    run_candidate_list_job(
                        verifier,
                        candidates,
                        num_threads,
                        cancel_c,
                        attempts_c,
                        log_tx,
                        outcome_tx,
                    );
                })
                .map_err(|e| CrackError::Io(format!("failed to spawn context worker: {e}")))?;
            (estimate, types::SessionJobSpec::NonResumable, handle)
        }
    };

    Ok(CrackHandle {
        cancel,
        attempts,
        total_estimate,
        log_rx,
        outcome_rx,
        started_at,
        prior_elapsed_secs,
        finished: None,
        finished_elapsed: None,
        worker: Some(worker),
        target_sha256: config.target_sha256,
        job_spec,
        wordlist_line_offset,
        wordlist_byte_offset,
        mask_next_index,
    })
}

fn choose_mask_chunk_size(info: &CrackTargetInfo) -> u128 {
    let cipher = info.cipher.to_ascii_lowercase();
    if cipher.contains("zipcrypto") {
        512
    } else if cipher.contains("r2") || cipher.contains("r3") || cipher.contains("rc4") {
        128
    } else if cipher.contains("7z") || cipher.contains("agile") || cipher.contains("r6") {
        8
    } else {
        32
    }
}

fn estimate_wordlist_total(path: &std::path::Path, apply_rules: bool) -> Option<u64> {
    let file = File::open(path).ok()?;
    let meta = file.metadata().ok()?;
    let file_len = meta.len();
    if file_len == 0 {
        return Some(0);
    }
    // For files <= 16 MiB, count exact non-empty lines quickly; for larger files,
    // extrapolate from the first 256 KiB sample so startup stays instantaneous.
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut line = Vec::with_capacity(64);
    let mut lines = 0u64;
    let mut bytes_read = 0u64;
    let sample_cap = 16 * 1024 * 1024u64;
    loop {
        line.clear();
        let n = reader.read_until(b'\n', &mut line).ok()?;
        if n == 0 {
            break;
        }
        bytes_read = bytes_read.saturating_add(n as u64);
        if line.iter().any(|&b| !matches!(b, b'\r' | b'\n')) {
            lines = lines.saturating_add(1);
        }
        if file_len > sample_cap && bytes_read >= 256 * 1024 {
            let avg = bytes_read as f64 / lines.max(1) as f64;
            let est_lines = (file_len as f64 / avg.max(1.0)) as u64;
            return Some(est_lines.saturating_mul(estimated_variants_per_word(apply_rules) as u64));
        }
    }
    Some(lines.saturating_mul(estimated_variants_per_word(apply_rules) as u64))
}

struct WorkQueue<T> {
    queue: VecDeque<T>,
    done: bool,
    max_batches: usize,
}

#[allow(clippy::too_many_arguments)]
fn run_wordlist_job(
    verifier: Arc<dyn PasswordVerifier>,
    path: &std::path::Path,
    apply_rules: bool,
    extra_rules: Option<Vec<RuleChain>>,
    markov: Option<Arc<MarkovModel>>,
    start_line: u64,
    start_byte: u64,
    line_offset: Arc<AtomicU64>,
    byte_offset: Arc<AtomicU64>,
    num_threads: usize,
    cancel: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    log_tx: SyncSender<String>,
    outcome_tx: mpsc::Sender<CrackState>,
) {
    use std::io::{Seek, SeekFrom};

    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            let _ = outcome_tx.send(CrackState::Failed(format!(
                "failed to open wordlist '{}': {e}",
                path.display()
            )));
            return;
        }
    };
    if start_byte > 0
        && let Err(e) = file.seek(SeekFrom::Start(start_byte))
    {
        let _ = outcome_tx.send(CrackState::Failed(format!(
            "failed to seek wordlist '{}' to offset {start_byte}: {e}",
            path.display()
        )));
        return;
    }

    let batch_size = if apply_rules {
        64usize
    } else {
        choose_mask_chunk_size(verifier.info()).min(256) as usize
    };
    let shared = Arc::new((
        Mutex::new(WorkQueue::<Vec<String>> {
            queue: VecDeque::new(),
            done: false,
            max_batches: (num_threads * WORK_QUEUE_BATCHES_PER_THREAD).max(4),
        }),
        Condvar::new(),
    ));
    let found_pw: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    thread::scope(|scope| {
        let mut workers = Vec::with_capacity(num_threads);
        for _ in 0..num_threads {
            let verifier_w = Arc::clone(&verifier);
            let shared_w = Arc::clone(&shared);
            let cancel_w = Arc::clone(&cancel);
            let attempts_w = Arc::clone(&attempts);
            let found_w = Arc::clone(&found_pw);
            let log_w = log_tx.clone();
            workers.push(scope.spawn(move || {
                loop {
                    let batch = {
                        let (lock, cv) = &*shared_w;
                        let mut guard = match lock.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        while guard.queue.is_empty()
                            && !guard.done
                            && !cancel_w.load(Ordering::Acquire)
                        {
                            guard = match cv.wait(guard) {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                        }
                        if cancel_w.load(Ordering::Acquire) {
                            break;
                        }
                        match guard.queue.pop_front() {
                            Some(b) => {
                                cv.notify_all();
                                b
                            }
                            None => break,
                        }
                    };

                    let mut local_count = 0u64;
                    for cand in batch {
                        if cancel_w.load(Ordering::Acquire) {
                            break;
                        }
                        let matched = verifier_w.verify(&cand);
                        local_count += 1;
                        if matched {
                            cancel_w.store(true, Ordering::Release);
                            let mut slot = match found_w.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            if slot.is_none() {
                                *slot = Some(cand);
                            }
                            let (_, cv) = &*shared_w;
                            cv.notify_all();
                            break;
                        }
                        if !cancel_w.load(Ordering::Acquire) {
                            let _ = log_w.try_send(cand);
                        }
                        if local_count >= 8 {
                            attempts_w.fetch_add(local_count, Ordering::Relaxed);
                            local_count = 0;
                        }
                    }
                    if local_count > 0 {
                        attempts_w.fetch_add(local_count, Ordering::Relaxed);
                    }
                }
            }));
        }

        // Producer thread reads lines, deduplicates base words and mangled variants
        // via `WordDeduper` (exact up to 64 MiB), optionally applies user RuleChains
        // and Markov ranking, and feeds bounded batches with backpressure.
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut raw_line = Vec::with_capacity(128);
        let mut deduper = WordDeduper::new();
        let mut bloom_fallback: Option<BloomDeduper> = None;
        let mut variants = Vec::with_capacity(384);
        let mut batch = Vec::with_capacity(batch_size);
        let mut cur_line = start_line;
        let mut cur_byte = start_byte;

        while !cancel.load(Ordering::Acquire) {
            raw_line.clear();
            let n = match reader.read_until(b'\n', &mut raw_line) {
                Ok(n) => n,
                Err(e) => {
                    cancel.store(true, Ordering::Release);
                    let (lock, cv) = &*shared;
                    let mut guard = match lock.lock() {
                        Ok(g) => g,
                        Err(p) => p.into_inner(),
                    };
                    guard.done = true;
                    cv.notify_all();
                    drop(guard);
                    for w in workers {
                        let _ = w.join();
                    }
                    let _ =
                        outcome_tx.send(CrackState::Failed(format!("wordlist read error: {e}")));
                    return;
                }
            };
            if n == 0 {
                break;
            }
            cur_line = cur_line.saturating_add(1);
            cur_byte = cur_byte.saturating_add(n as u64);
            line_offset.store(cur_line, Ordering::Release);
            byte_offset.store(cur_byte, Ordering::Release);

            while raw_line.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
                raw_line.pop();
            }
            if raw_line.is_empty() || raw_line.len() > MAX_WORD_LINE_BYTES {
                continue;
            }
            let word = String::from_utf8_lossy(&raw_line);
            if apply_rules || extra_rules.is_some() {
                variants.clear();
                if apply_rules {
                    mangle_word_if(&word, true, &mut variants);
                } else {
                    variants.push(word.clone().into_owned());
                }
                if let Some(ref chains) = extra_rules {
                    apply_rule_chains(&word, chains, &mut variants);
                }
                if let Some(ref model) = markov {
                    model.rank_candidates(&mut variants);
                }
                for v in variants.drain(..) {
                    if !deduper.insert(&v) {
                        continue;
                    }
                    if deduper.is_capped() {
                        let bloom = bloom_fallback
                            .get_or_insert_with(|| BloomDeduper::with_bytes(BLOOM_FALLBACK_BYTES));
                        if !bloom.insert(&v) {
                            continue;
                        }
                    }
                    batch.push(v);
                    if batch.len() >= batch_size {
                        let to_push = std::mem::replace(&mut batch, Vec::with_capacity(batch_size));
                        if !push_batch(&shared, &cancel, to_push) {
                            break;
                        }
                    }
                }
            } else {
                if !deduper.insert(&word) {
                    continue;
                }
                if deduper.is_capped() {
                    let bloom = bloom_fallback
                        .get_or_insert_with(|| BloomDeduper::with_bytes(BLOOM_FALLBACK_BYTES));
                    if !bloom.insert(&word) {
                        continue;
                    }
                }
                batch.push(word.into_owned());
                if batch.len() >= batch_size {
                    let to_push = std::mem::replace(&mut batch, Vec::with_capacity(batch_size));
                    if !push_batch(&shared, &cancel, to_push) {
                        break;
                    }
                }
            }
        }

        if !batch.is_empty() && !cancel.load(Ordering::Acquire) {
            let _ = push_batch(&shared, &cancel, batch);
        }

        {
            let (lock, cv) = &*shared;
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(p) => p.into_inner(),
            };
            guard.done = true;
            cv.notify_all();
        }

        for w in workers {
            let _ = w.join();
        }
    });

    let found = match found_pw.lock() {
        Ok(mut g) => g.take(),
        Err(p) => p.into_inner().take(),
    };
    let state = if let Some(pw) = found {
        CrackState::Found(pw)
    } else if cancel.load(Ordering::Acquire) {
        CrackState::Cancelled
    } else {
        CrackState::Exhausted
    };
    let _ = outcome_tx.send(state);
}

fn push_batch<T>(
    shared: &Arc<(Mutex<WorkQueue<T>>, Condvar)>,
    cancel: &AtomicBool,
    batch: T,
) -> bool {
    let (lock, cv) = &**shared;
    let mut guard = match lock.lock() {
        Ok(g) => g,
        Err(p) => p.into_inner(),
    };
    while guard.queue.len() >= guard.max_batches && !cancel.load(Ordering::Acquire) {
        guard = match cv.wait(guard) {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
    }
    if cancel.load(Ordering::Acquire) {
        return false;
    }
    guard.queue.push_back(batch);
    cv.notify_one();
    true
}

#[allow(clippy::too_many_arguments)]
fn run_mask_job(
    verifier: Arc<dyn PasswordVerifier>,
    spec: MaskSpec,
    total_keyspace: Option<u128>,
    chunk_size: u128,
    start_index: u128,
    cursor_out: Arc<Mutex<u128>>,
    num_threads: usize,
    cancel: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    log_tx: SyncSender<String>,
    outcome_tx: mpsc::Sender<CrackState>,
) {
    let spec = Arc::new(spec);
    {
        let mut cur = match cursor_out.lock() {
            Ok(g) => g,
            Err(p) => p.into_inner(),
        };
        *cur = start_index;
    }
    let cursor = cursor_out;
    let found_pw: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    thread::scope(|scope| {
        let mut workers = Vec::with_capacity(num_threads);
        for _ in 0..num_threads {
            let verifier_w = Arc::clone(&verifier);
            let spec_w = Arc::clone(&spec);
            let cursor_w = Arc::clone(&cursor);
            let cancel_w = Arc::clone(&cancel);
            let attempts_w = Arc::clone(&attempts);
            let found_w = Arc::clone(&found_pw);
            let log_w = log_tx.clone();
            workers.push(scope.spawn(move || {
                let mut buf = String::with_capacity(32);
                loop {
                    if cancel_w.load(Ordering::Acquire) {
                        break;
                    }
                    let range = {
                        let mut cur = match cursor_w.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        if let Some(total) = total_keyspace {
                            if *cur >= total {
                                break;
                            }
                            let start = *cur;
                            let end = start.saturating_add(chunk_size).min(total);
                            *cur = end;
                            (start, end)
                        } else {
                            let start = *cur;
                            let Some(end) = start.checked_add(chunk_size) else {
                                break;
                            };
                            *cur = end;
                            (start, end)
                        }
                    };

                    let mut local_count = 0u64;
                    let mut idx = range.0;
                    while idx < range.1 {
                        if cancel_w.load(Ordering::Acquire) {
                            break;
                        }
                        if !spec_w.candidate_at(idx, &mut buf) {
                            cancel_w.store(true, Ordering::Release);
                            break;
                        }
                        let matched = verifier_w.verify(&buf);
                        local_count += 1;
                        if matched {
                            cancel_w.store(true, Ordering::Release);
                            let mut slot = match found_w.lock() {
                                Ok(g) => g,
                                Err(p) => p.into_inner(),
                            };
                            if slot.is_none() {
                                *slot = Some(buf.clone());
                            }
                            break;
                        }
                        if !cancel_w.load(Ordering::Acquire) {
                            let _ = log_w.try_send(buf.clone());
                        }
                        if local_count >= 16 {
                            attempts_w.fetch_add(local_count, Ordering::Relaxed);
                            local_count = 0;
                        }
                        idx += 1;
                    }
                    if local_count > 0 {
                        attempts_w.fetch_add(local_count, Ordering::Relaxed);
                    }
                }
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let found = match found_pw.lock() {
        Ok(mut g) => g.take(),
        Err(p) => p.into_inner().take(),
    };
    let state = if let Some(pw) = found {
        CrackState::Found(pw)
    } else if cancel.load(Ordering::Acquire) {
        CrackState::Cancelled
    } else {
        CrackState::Exhausted
    };
    let _ = outcome_tx.send(state);
}

fn load_word_list(path: &std::path::Path, max_words: usize) -> Result<Vec<String>, CrackError> {
    if !path.is_file() {
        return Err(CrackError::Io(format!(
            "wordlist path is not a readable file: {}",
            path.display()
        )));
    }
    let file = File::open(path)
        .map_err(|e| CrackError::Io(format!("failed to open '{}': {e}", path.display())))?;
    let mut reader = BufReader::with_capacity(64 * 1024, file);
    let mut raw = Vec::with_capacity(128);
    let mut words = Vec::new();
    while words.len() < max_words {
        raw.clear();
        let n = reader
            .read_until(b'\n', &mut raw)
            .map_err(|e| CrackError::Io(format!("failed to read '{}': {e}", path.display())))?;
        if n == 0 {
            break;
        }
        while raw.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
            raw.pop();
        }
        if raw.is_empty() || raw.len() > MAX_WORD_LINE_BYTES {
            continue;
        }
        words.push(String::from_utf8_lossy(&raw).into_owned());
    }
    Ok(words)
}

#[allow(clippy::too_many_arguments)]
fn run_candidate_list_job(
    verifier: Arc<dyn PasswordVerifier>,
    candidates: Vec<String>,
    num_threads: usize,
    cancel: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    log_tx: SyncSender<String>,
    outcome_tx: mpsc::Sender<CrackState>,
) {
    let total = candidates.len();
    let cursor = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let found_pw: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let cands_arc = Arc::new(candidates);

    thread::scope(|scope| {
        let mut workers = Vec::with_capacity(num_threads);
        for _ in 0..num_threads {
            let v = Arc::clone(&verifier);
            let c = Arc::clone(&cancel);
            let a = Arc::clone(&attempts);
            let l = log_tx.clone();
            let f = Arc::clone(&found_pw);
            let cur = Arc::clone(&cursor);
            let list = Arc::clone(&cands_arc);
            workers.push(scope.spawn(move || {
                let mut local_count = 0u64;
                loop {
                    if c.load(Ordering::Acquire) {
                        break;
                    }
                    let idx = cur.fetch_add(1, Ordering::Relaxed);
                    if idx >= total {
                        break;
                    }
                    let cand = &list[idx];
                    let matched = v.verify(cand);
                    local_count += 1;
                    if matched {
                        c.store(true, Ordering::Release);
                        let mut slot = match f.lock() {
                            Ok(g) => g,
                            Err(p) => p.into_inner(),
                        };
                        if slot.is_none() {
                            *slot = Some(cand.clone());
                        }
                        break;
                    }
                    if !c.load(Ordering::Acquire) {
                        let _ = l.try_send(cand.clone());
                    }
                    if local_count >= 8 {
                        a.fetch_add(local_count, Ordering::Relaxed);
                        local_count = 0;
                    }
                }
                if local_count > 0 {
                    a.fetch_add(local_count, Ordering::Relaxed);
                }
            }));
        }
        for w in workers {
            let _ = w.join();
        }
    });

    let found = match found_pw.lock() {
        Ok(mut g) => g.take(),
        Err(p) => p.into_inner().take(),
    };
    let state = if let Some(pw) = found {
        CrackState::Found(pw)
    } else if cancel.load(Ordering::Acquire) {
        CrackState::Cancelled
    } else {
        CrackState::Exhausted
    };
    let _ = outcome_tx.send(state);
}
