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
    MaskSpec, RuleChain, RuleOp, WordDeduper, apply_rule_chains, estimated_variants_per_word,
    mangle_word, mangle_word_if,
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

impl CrackHandle {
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
            .unwrap_or_else(|| self.started_at.elapsed().as_secs_f64());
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

    let cancel = Arc::new(AtomicBool::new(false));
    let attempts = Arc::new(AtomicU64::new(0));
    let (log_tx, log_rx) = mpsc::sync_channel::<String>(LOG_CHANNEL_CAP);
    let (outcome_tx, outcome_rx) = mpsc::channel::<CrackState>();
    let started_at = Instant::now();

    let (total_estimate, worker) = match config.mode {
        CrackMode::Wordlist { path, apply_rules } => {
            if !path.is_file() {
                return Err(CrackError::Io(format!(
                    "wordlist path is not a readable file: {}",
                    path.display()
                )));
            }
            // Quick line count estimate for ETA (capped to avoid stalling on huge files).
            let estimate = estimate_wordlist_total(&path, apply_rules);
            let cancel_c = Arc::clone(&cancel);
            let attempts_c = Arc::clone(&attempts);
            let handle = thread::Builder::new()
                .name("viewpoint-crack".to_string())
                .spawn(move || {
                    run_wordlist_job(
                        verifier,
                        &path,
                        apply_rules,
                        num_threads,
                        cancel_c,
                        attempts_c,
                        log_tx,
                        outcome_tx,
                    );
                })
                .map_err(|e| CrackError::Io(format!("failed to spawn crack coordinator: {e}")))?;
            (estimate, handle)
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
            let cancel_c = Arc::clone(&cancel);
            let attempts_c = Arc::clone(&attempts);
            let handle = thread::Builder::new()
                .name("viewpoint-crack".to_string())
                .spawn(move || {
                    run_mask_job(
                        verifier,
                        spec,
                        total_u128,
                        chunk_size,
                        num_threads,
                        cancel_c,
                        attempts_c,
                        log_tx,
                        outcome_tx,
                    );
                })
                .map_err(|e| CrackError::Io(format!("failed to spawn crack coordinator: {e}")))?;
            (estimate, handle)
        }
    };

    Ok(CrackHandle {
        cancel,
        attempts,
        total_estimate,
        log_rx,
        outcome_rx,
        started_at,
        finished: None,
        finished_elapsed: None,
        worker: Some(worker),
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
    num_threads: usize,
    cancel: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    log_tx: SyncSender<String>,
    outcome_tx: mpsc::Sender<CrackState>,
) {
    let file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            let _ = outcome_tx.send(CrackState::Failed(format!(
                "failed to open wordlist '{}': {e}",
                path.display()
            )));
            return;
        }
    };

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
        // via `WordDeduper` (exact up to 64 MiB), and feeds bounded batches with backpressure.
        let mut reader = BufReader::with_capacity(64 * 1024, file);
        let mut raw_line = Vec::with_capacity(128);
        let mut deduper = WordDeduper::new();
        let mut variants = Vec::with_capacity(320);
        let mut batch = Vec::with_capacity(batch_size);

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
            while raw_line.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
                raw_line.pop();
            }
            if raw_line.is_empty() || raw_line.len() > MAX_WORD_LINE_BYTES {
                continue;
            }
            let word = String::from_utf8_lossy(&raw_line);
            if apply_rules {
                variants.clear();
                mangle_word_if(&word, true, &mut variants);
                for v in variants.drain(..) {
                    if !deduper.insert(&v) {
                        continue;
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
    num_threads: usize,
    cancel: Arc<AtomicBool>,
    attempts: Arc<AtomicU64>,
    log_tx: SyncSender<String>,
    outcome_tx: mpsc::Sender<CrackState>,
) {
    let spec = Arc::new(spec);
    let cursor = Arc::new(Mutex::new(0u128));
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
