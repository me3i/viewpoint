//! Safe, parameterized SQLite workspace and investigation history store via `rusqlite`.

#![forbid(unsafe_code)]

use std::path::Path;

use rusqlite::{Connection, OptionalExtension, params};
use thiserror::Error;
use viewpoint_core::InvestigationReport;

/// Errors returned by the SQLite workspace store.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("SQLite error: {0}")]
    Sqlite(#[from] rusqlite::Error),
}

/// Summary row of a stored past investigation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryEntry {
    pub id: i64,
    pub root_name: String,
    pub root_path: String,
    pub root_sha256: String,
    pub mode: String,
    pub format_label: String,
    pub size_bytes: i64,
    pub artifacts_count: i64,
    pub findings_count: i64,
    pub finished_at: String,
}

/// Safe `rusqlite`-backed workspace and investigation history store.
pub struct WorkspaceStore {
    conn: Connection,
}

impl WorkspaceStore {
    /// Open or create a SQLite workspace database at `path` and initialize its schema.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let conn = Connection::open(path)?;
        conn.busy_timeout(std::time::Duration::from_secs(30))?;
        let _mode: String = conn.query_row("PRAGMA journal_mode = WAL", [], |row| row.get(0))?;
        conn.execute_batch("PRAGMA synchronous = NORMAL;")?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    /// Open an in-memory SQLite store (useful for tests).
    pub fn open_in_memory() -> Result<Self, StoreError> {
        let conn = Connection::open_in_memory()?;
        let store = Self { conn };
        store.init_schema()?;
        Ok(store)
    }

    fn init_schema(&self) -> Result<(), StoreError> {
        self.conn.execute_batch(
            "PRAGMA foreign_keys = ON;
            CREATE TABLE IF NOT EXISTS investigations (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                root_name TEXT NOT NULL,
                root_path TEXT NOT NULL DEFAULT '',
                root_sha256 TEXT NOT NULL,
                mode TEXT NOT NULL,
                format_label TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                artifacts_count INTEGER NOT NULL,
                findings_count INTEGER NOT NULL,
                finished_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS notes (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                investigation_id INTEGER NOT NULL,
                body TEXT NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (investigation_id) REFERENCES investigations(id) ON DELETE CASCADE
            );
            CREATE INDEX IF NOT EXISTS idx_investigations_root_path ON investigations (root_path);
            CREATE INDEX IF NOT EXISTS idx_investigations_root_sha256 ON investigations (root_sha256);",
        )?;
        Ok(())
    }

    /// Record an investigation in history using parameterized binds and return its row id.
    pub fn record(&self, report: &InvestigationReport) -> Result<i64, StoreError> {
        let root = report.artifacts.first();
        let sha = root.map_or("", |r| r.hashes.sha256.as_str());
        let label = root.map_or("unknown", |r| r.identification.primary.label.as_str());
        let size = root.map_or(0i64, |r| r.size as i64);
        let path_val = report.root_path.as_deref().unwrap_or("");
        let mode_s = report.mode.to_string();

        self.conn.execute(
            "INSERT INTO investigations
                (root_name, root_path, root_sha256, mode, format_label, size_bytes, artifacts_count, findings_count, finished_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                report.root_name,
                path_val,
                sha,
                mode_s,
                label,
                size,
                report.artifacts.len() as i64,
                report.findings.len() as i64,
                report.finished_at
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// List the most recent investigations (bounded by `limit`).
    pub fn list_recent(&self, limit: usize) -> Result<Vec<HistoryEntry>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, root_name, root_path, root_sha256, mode, format_label, size_bytes, artifacts_count, findings_count, finished_at
             FROM investigations
             ORDER BY id DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit.min(200) as i64], |row| {
            Ok(HistoryEntry {
                id: row.get(0)?,
                root_name: row.get(1)?,
                root_path: row.get::<_, Option<String>>(2)?.unwrap_or_default(),
                root_sha256: row.get(3)?,
                mode: row.get(4)?,
                format_label: row.get(5)?,
                size_bytes: row.get(6)?,
                artifacts_count: row.get(7)?,
                findings_count: row.get(8)?,
                finished_at: row.get(9)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Detect if a previously investigated file changed its SHA-256 hash.
    /// Returns `Ok(false)` when `root_path` is empty (e.g., stdin scans) so unrelated inputs do not collide.
    pub fn check_changed_by_path(
        &self,
        root_path: &str,
        _root_name: &str,
        current_sha256: &str,
    ) -> Result<bool, StoreError> {
        if root_path.is_empty() {
            return Ok(false);
        }
        let prev: Option<String> = self
            .conn
            .query_row(
                "SELECT root_sha256 FROM investigations WHERE root_path = ?1 ORDER BY id DESC LIMIT 1",
                params![root_path],
                |row| row.get(0),
            )
            .optional()?;
        Ok(prev.is_some_and(|p| p != current_sha256))
    }

    /// Detect if a previously investigated file name changed its SHA-256 hash.
    pub fn check_changed(&self, root_name: &str, current_sha256: &str) -> Result<bool, StoreError> {
        let prev: Option<String> = self
            .conn
            .query_row(
                "SELECT root_sha256 FROM investigations WHERE root_name = ?1 ORDER BY id DESC LIMIT 1",
                params![root_name],
                |row| row.get(0),
            )
            .optional()?;
        Ok(prev.is_some_and(|p| p != current_sha256))
    }

    /// Add an investigator note attached to a stored investigation.
    pub fn add_note(&self, investigation_id: i64, body: &str) -> Result<i64, StoreError> {
        let now = chrono::Utc::now().to_rfc3339();
        self.conn.execute(
            "INSERT INTO notes (investigation_id, body, created_at) VALUES (?1, ?2, ?3)",
            params![investigation_id, body, now],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// List notes for a given investigation in chronological order.
    pub fn list_notes(
        &self,
        investigation_id: i64,
    ) -> Result<Vec<(i64, String, String)>, StoreError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, body, created_at FROM notes WHERE investigation_id = ?1 ORDER BY id ASC",
        )?;
        let rows = stmt.query_map(params![investigation_id], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?))
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{AnalyzerRegistry, Engine, InvestigationMode};

    #[test]
    fn records_lists_and_detects_hash_change() {
        let path =
            std::env::temp_dir().join(format!("viewpoint_store_test_{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = WorkspaceStore::open(&path).expect("open sqlite");
        let engine = Engine::new(AnalyzerRegistry::new());
        let r1 = engine.investigate_bytes(
            "evidence.bin",
            None,
            b"original bytes".to_vec(),
            InvestigationMode::Default,
            None,
            None,
        );
        let row_id = store.record(&r1).expect("record r1");
        assert!(row_id > 0);
        let recent = store.list_recent(10).expect("list");
        assert_eq!(recent.len(), 1);
        assert_eq!(recent[0].root_name, "evidence.bin");

        let changed = store
            .check_changed("evidence.bin", "0000deadbeef")
            .expect("check");
        assert!(changed);
        let same = store
            .check_changed("evidence.bin", &r1.artifacts[0].hashes.sha256)
            .expect("check same");
        assert!(!same);

        let note_id = store.add_note(row_id, "checked header").expect("add note");
        assert!(note_id > 0);
        let notes = store.list_notes(row_id).expect("list notes");
        assert_eq!(notes.len(), 1);
        assert_eq!(notes[0].1, "checked header");

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn check_changed_by_path_returns_false_for_empty_path_and_creates_indexes() {
        let store = WorkspaceStore::open_in_memory().expect("open mem sqlite");
        let engine = Engine::new(AnalyzerRegistry::new());
        let r1 = engine.investigate_bytes(
            "stdin",
            None,
            b"first stdin".to_vec(),
            InvestigationMode::Default,
            None,
            None,
        );
        store.record(&r1).expect("record stdin");
        assert!(
            !store
                .check_changed_by_path("", "stdin", "deadbeef")
                .expect("empty path must not collide")
        );

        let idx_count: i64 = store
            .conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'index' AND name IN ('idx_investigations_root_path', 'idx_investigations_root_sha256')",
                [],
                |row| row.get(0),
            )
            .expect("count indexes");
        assert_eq!(idx_count, 2);
    }

    #[test]
    fn enables_wal_and_busy_timeout_and_preserves_concurrent_writes() {
        let path = std::env::temp_dir().join(format!(
            "viewpoint_store_wal_test_{}.db",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));

        let store = WorkspaceStore::open(&path).expect("open sqlite");
        let mode: String = store
            .conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .expect("query journal_mode");
        assert_eq!(mode.to_ascii_lowercase(), "wal");
        let busy_ms: i64 = store
            .conn
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .expect("query busy_timeout");
        assert!(
            busy_ms >= 5000,
            "expected busy_timeout >= 5000ms, got {busy_ms}"
        );
        drop(store);

        let threads = 16usize;
        let per_thread = 10usize;
        let mut handles = Vec::new();
        for t in 0..threads {
            let p = path.clone();
            handles.push(std::thread::spawn(move || {
                let engine = Engine::new(AnalyzerRegistry::new());
                for i in 0..per_thread {
                    let s = WorkspaceStore::open(&p).expect("concurrent open");
                    let r = engine.investigate_bytes(
                        &format!("t{t}_i{i}.bin"),
                        None,
                        format!("payload-{t}-{i}").into_bytes(),
                        InvestigationMode::Default,
                        None,
                        None,
                    );
                    s.record(&r).expect("concurrent record");
                }
            }));
        }
        for h in handles {
            h.join().expect("thread join");
        }

        let store = WorkspaceStore::open(&path).expect("reopen sqlite");
        let count: i64 = store
            .conn
            .query_row("SELECT COUNT(*) FROM investigations", [], |row| row.get(0))
            .expect("count rows");
        assert_eq!(count, (threads * per_thread) as i64);

        let _ = std::fs::remove_file(&path);
        let _ = std::fs::remove_file(path.with_extension("db-wal"));
        let _ = std::fs::remove_file(path.with_extension("db-shm"));
    }
}
