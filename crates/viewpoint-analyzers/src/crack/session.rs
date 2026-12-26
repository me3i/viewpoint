//! Session save/resume persistence for long-running crack jobs.
//!
//! Stores deterministic resume offsets (wordlist line/byte offset or mask
//! keyspace index) bound to the SHA-256 digest of the target file so resuming
//! against a different artifact is rejected cleanly.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Current on-disk session format version.
pub const SESSION_VERSION: u32 = 1;

/// Maximum session file size accepted on load (64 KiB).
pub const MAX_SESSION_BYTES: u64 = 64 * 1024;

/// Saved attack mode and deterministic resume cursor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum SessionMode {
    Wordlist {
        path: PathBuf,
        apply_rules: bool,
        /// Number of wordlist lines already dispatched to workers.
        line_offset: u64,
        /// Byte offset immediately after `line_offset` in the wordlist file.
        byte_offset: u64,
    },
    Mask {
        charset: String,
        pattern: String,
        max_length: usize,
        /// Next bijective keyspace index to test (decimal string for u128 JSON safety).
        next_index: String,
    },
}

/// Serializable checkpoint for pausing and resuming a crack run.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CrackSession {
    pub version: u32,
    pub target_sha256: String,
    pub mode: SessionMode,
    pub attempts: u64,
    pub elapsed_secs: f64,
}

impl CrackSession {
    /// Validate internal invariants before saving or resuming.
    pub fn validate(&self) -> Result<(), String> {
        if self.version != SESSION_VERSION {
            return Err(format!(
                "unsupported session version {} (expected {SESSION_VERSION})",
                self.version
            ));
        }
        if self.target_sha256.len() != 64
            || !self.target_sha256.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err("invalid target_sha256 in session file".to_string());
        }
        if !self.elapsed_secs.is_finite() || self.elapsed_secs < 0.0 {
            return Err("invalid elapsed_secs in session file".to_string());
        }
        if let SessionMode::Mask { next_index, .. } = &self.mode {
            next_index
                .parse::<u128>()
                .map_err(|_| "invalid mask next_index in session file".to_string())?;
        }
        Ok(())
    }

    /// Persist this session atomically (temp file + rename) to `path`.
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        self.validate()?;
        let json = serde_json::to_vec_pretty(self)
            .map_err(|e| format!("failed to serialize crack session: {e}"))?;
        if json.len() as u64 > MAX_SESSION_BYTES {
            return Err(format!(
                "crack session exceeds {MAX_SESSION_BYTES} byte limit"
            ));
        }
        let tmp_path = path.with_extension("vp_session_tmp");
        let mut f = fs::File::create(&tmp_path)
            .map_err(|e| format!("failed to create session temp file: {e}"))?;
        f.write_all(&json)
            .map_err(|e| format!("failed to write session temp file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("failed to flush session temp file: {e}"))?;
        drop(f);
        fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to finalize session file '{}': {e}", path.display()))?;
        Ok(())
    }

    /// Load and validate a session file from disk, enforcing `MAX_SESSION_BYTES`.
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let meta = fs::metadata(path)
            .map_err(|e| format!("failed to stat session file '{}': {e}", path.display()))?;
        if meta.len() == 0 {
            return Err("session file is empty".to_string());
        }
        if meta.len() > MAX_SESSION_BYTES {
            return Err(format!(
                "session file exceeds maximum size of {MAX_SESSION_BYTES} bytes"
            ));
        }
        let raw = fs::read(path)
            .map_err(|e| format!("failed to read session file '{}': {e}", path.display()))?;
        let session: Self =
            serde_json::from_slice(&raw).map_err(|e| format!("malformed session JSON: {e}"))?;
        session.validate()?;
        Ok(session)
    }

    /// Verify this session belongs to the target bytes whose SHA-256 hex digest is given.
    pub fn ensure_matches_target(&self, expected_sha256: &str) -> Result<(), String> {
        if !self.target_sha256.eq_ignore_ascii_case(expected_sha256) {
            return Err(
                "session target_sha256 does not match the currently loaded file".to_string(),
            );
        }
        Ok(())
    }

    /// Parse the mask resume index if this is a mask session.
    #[must_use]
    pub fn mask_next_index(&self) -> Option<u128> {
        match &self.mode {
            SessionMode::Mask { next_index, .. } => next_index.parse::<u128>().ok(),
            SessionMode::Wordlist { .. } => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_sha() -> String {
        "a".repeat(64)
    }

    #[test]
    fn session_save_load_roundtrip_and_target_check() {
        let dir = std::env::temp_dir().join(format!("vp_session_test_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("run.session.json");

        let s = CrackSession {
            version: SESSION_VERSION,
            target_sha256: sample_sha(),
            mode: SessionMode::Mask {
                charset: "abc".to_string(),
                pattern: "?l?l?d".to_string(),
                max_length: 3,
                next_index: "42".to_string(),
            },
            attempts: 42,
            elapsed_secs: 1.5,
        };
        s.save_to_path(&p).unwrap();

        let loaded = CrackSession::load_from_path(&p).unwrap();
        assert_eq!(loaded, s);
        assert_eq!(loaded.mask_next_index(), Some(42));
        assert!(loaded.ensure_matches_target(&sample_sha()).is_ok());
        assert!(loaded.ensure_matches_target(&"b".repeat(64)).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn session_rejects_empty_malformed_and_bad_version() {
        let dir = std::env::temp_dir().join(format!("vp_session_bad_{}", std::process::id()));
        let _ = fs::create_dir_all(&dir);
        let p = dir.join("bad.json");

        fs::write(&p, b"").unwrap();
        assert!(CrackSession::load_from_path(&p).is_err());

        fs::write(&p, b"{not json").unwrap();
        assert!(CrackSession::load_from_path(&p).is_err());

        let bad_ver = CrackSession {
            version: 99,
            target_sha256: sample_sha(),
            mode: SessionMode::Wordlist {
                path: PathBuf::from("/tmp/w.txt"),
                apply_rules: true,
                line_offset: 10,
                byte_offset: 120,
            },
            attempts: 10,
            elapsed_secs: 0.5,
        };
        let raw = serde_json::to_vec(&bad_ver).unwrap();
        fs::write(&p, raw).unwrap();
        assert!(CrackSession::load_from_path(&p).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
