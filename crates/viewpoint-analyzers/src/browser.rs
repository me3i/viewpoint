//! Schema-aware, read-only Chrome/Chromium and Firefox SQLite artifact analyzer.
//!
//! Supports:
//! - Chrome/Chromium `History` (`urls`, `downloads`, `downloads_url_chains`)
//! - Chrome/Chromium `Cookies` (`cookies` — values redacted/present-only by default)
//! - Firefox `places.sqlite` (`moz_places`, download annotations via `moz_annos`)
//! - Firefox `cookies.sqlite` (`moz_cookies` — values redacted/present-only by default)
//!
//! Emits normalized ISO-8601 UTC visit/download timestamps under `group: "browser"`
//! so they automatically populate the unified `TIMELINE`.

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use rusqlite::{Connection, OpenFlags};
use viewpoint_core::{
    Analyzer, AnalyzerContext, AnalyzerOutput, Confidence, EvidenceStatus, FindingDraft,
    MetadataEntry, Severity, UnresolvedDraft,
};

const MAX_DB_BYTES: usize = 256 * 1024 * 1024;
const MAX_ROWS_PER_TABLE: usize = 50;
const MAX_FINDINGS: usize = 40;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDbGuard(PathBuf);

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Convert WebKit/Chrome timestamp (microseconds since 1601-01-01T00:00:00Z) to ISO-8601 UTC.
fn webkit_us_to_iso8601(us: i64) -> Option<String> {
    if us <= 0 {
        return None;
    }
    const EPOCH_DIFF_SECS: i64 = 11_644_473_600;
    let unix_secs = (us / 1_000_000).checked_sub(EPOCH_DIFF_SECS)?;
    if !(0..=4_102_444_800).contains(&unix_secs) {
        return None;
    }
    chrono::DateTime::from_timestamp(unix_secs, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Convert Mozilla PRTime (microseconds since 1970-01-01T00:00:00Z) to ISO-8601 UTC.
fn prtime_us_to_iso8601(us: i64) -> Option<String> {
    if us <= 0 {
        return None;
    }
    let unix_secs = us / 1_000_000;
    if !(0..=4_102_444_800).contains(&unix_secs) {
        return None;
    }
    chrono::DateTime::from_timestamp(unix_secs, 0)
        .map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

/// Convert Unix epoch seconds to ISO-8601 UTC.
fn unix_secs_to_iso8601(secs: i64) -> Option<String> {
    if !(1..=4_102_444_800).contains(&secs) {
        return None;
    }
    chrono::DateTime::from_timestamp(secs, 0).map(|dt| dt.format("%Y-%m-%dT%H:%M:%SZ").to_string())
}

fn trunc(s: &str, max: usize) -> String {
    let mut out = String::new();
    for (i, ch) in s.chars().enumerate() {
        if i >= max {
            out.push_str("...");
            break;
        }
        out.push(ch);
    }
    out
}

/// Schema-aware read-only browser SQLite analyzer (Chrome/Firefox).
pub struct BrowserSqliteAnalyzer;

impl Analyzer for BrowserSqliteAnalyzer {
    fn name(&self) -> &'static str {
        "browser_sqlite"
    }

    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
        ctx.data.starts_with(b"SQLite format 3\x00")
            && ctx.data.len() >= 100
            && ctx.data.len() <= MAX_DB_BYTES
    }

    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
        let mut out = AnalyzerOutput::default();
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp_path = std::env::temp_dir().join(format!("viewpoint_browser_{pid}_{id}.sqlite"));
        if fs::write(&tmp_path, ctx.data).is_err() {
            out.unresolved.push(UnresolvedDraft {
                reason: "Failed to stage SQLite database for read-only schema inspection"
                    .to_string(),
                offset: Some(0),
                limit_hit: false,
            });
            return out;
        }
        let _guard = TempDbGuard(tmp_path.clone());

        let conn = match Connection::open_with_flags(
            &tmp_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        ) {
            Ok(c) => c,
            Err(err) => {
                out.unresolved.push(UnresolvedDraft {
                    reason: format!("Failed to open SQLite database read-only: {err}"),
                    offset: Some(0),
                    limit_hit: false,
                });
                return out;
            }
        };

        let tables = list_tables(&conn);
        if tables.is_empty() {
            return out;
        }

        let mut findings = 0usize;

        // 1. Chrome/Chromium History
        if tables.contains("urls") {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: "schema".to_string(),
                value: "Chrome/Chromium History".to_string(),
                offset: None,
            });
            inspect_chrome_history(&conn, &mut out, &mut findings);
        }
        if tables.contains("downloads") {
            inspect_chrome_downloads(
                &conn,
                tables.contains("downloads_url_chains"),
                &mut out,
                &mut findings,
            );
        }

        // 2. Chrome/Chromium Cookies (redacted values)
        if tables.contains("cookies") {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: "schema".to_string(),
                value: "Chrome/Chromium Cookies".to_string(),
                offset: None,
            });
            inspect_chrome_cookies(&conn, &mut out, &mut findings);
        }

        // 3. Firefox places.sqlite
        if tables.contains("moz_places") {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: "schema".to_string(),
                value: "Firefox places.sqlite".to_string(),
                offset: None,
            });
            inspect_firefox_places(&conn, &mut out, &mut findings);
        }
        if tables.contains("moz_annos") && tables.contains("moz_anno_attributes") {
            inspect_firefox_downloads(&conn, &mut out, &mut findings);
        }

        // 4. Firefox cookies.sqlite (redacted values)
        if tables.contains("moz_cookies") {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: "schema".to_string(),
                value: "Firefox cookies.sqlite".to_string(),
                offset: None,
            });
            inspect_firefox_cookies(&conn, &mut out, &mut findings);
        }

        out
    }
}

fn list_tables(conn: &Connection) -> HashSet<String> {
    let mut set = HashSet::new();
    let Ok(mut stmt) = conn.prepare("SELECT name FROM sqlite_master WHERE type='table' LIMIT 200")
    else {
        return set;
    };
    let Ok(rows) = stmt.query_map([], |row| row.get::<_, String>(0)) else {
        return set;
    };
    for name in rows.flatten() {
        set.insert(name.to_ascii_lowercase());
    }
    set
}

fn inspect_chrome_history(conn: &Connection, out: &mut AnalyzerOutput, findings: &mut usize) {
    let sql = "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 0), COALESCE(last_visit_time, 0) \
               FROM urls ORDER BY last_visit_time DESC LIMIT ?1";
    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([MAX_ROWS_PER_TABLE as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
        ))
    }) else {
        return;
    };
    let mut count = 0usize;
    for item in rows.flatten() {
        let (url, title, visits, last_visit) = item;
        count += 1;
        let ts = webkit_us_to_iso8601(last_visit);
        if let Some(ref iso) = ts
            && count <= 20
        {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: format!("visit_time_{count}"),
                value: format!("{iso} | {}", trunc(&url, 160)),
                offset: None,
            });
        }
        if *findings < MAX_FINDINGS && count <= 10 {
            *findings += 1;
            out.findings.push(FindingDraft {
                title: format!("Browser history: {}", trunc(&url, 80)),
                category: "browser_artifact".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Chrome URL visited {visits} time(s) | Title: {} | Last visit: {}",
                    trunc(&title, 100),
                    ts.as_deref().unwrap_or("unknown")
                ),
                evidence: trunc(&url, 180),
                offset: None,
                extraction_hint: None,
            });
        }
    }
    if count > 0 {
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "history_entries".to_string(),
            value: count.to_string(),
            offset: None,
        });
    }
}

fn inspect_chrome_downloads(
    conn: &Connection,
    has_chains: bool,
    out: &mut AnalyzerOutput,
    findings: &mut usize,
) {
    let sql = if has_chains {
        "SELECT COALESCE(d.target_path, ''), COALESCE(d.tab_url, ''), COALESCE(c.url, ''), COALESCE(d.start_time, 0), COALESCE(d.total_bytes, 0) \
         FROM downloads d LEFT JOIN downloads_url_chains c ON d.id = c.id ORDER BY d.start_time DESC LIMIT ?1"
    } else {
        "SELECT COALESCE(target_path, ''), COALESCE(tab_url, ''), '', COALESCE(start_time, 0), COALESCE(total_bytes, 0) \
         FROM downloads ORDER BY start_time DESC LIMIT ?1"
    };
    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([MAX_ROWS_PER_TABLE as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, String>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
        ))
    }) else {
        return;
    };
    let mut count = 0usize;
    for (target, tab_url, chain_url, start_time, total_bytes) in rows.flatten() {
        count += 1;
        let src = if !chain_url.is_empty() {
            &chain_url
        } else {
            &tab_url
        };
        let ts = webkit_us_to_iso8601(start_time);
        if let Some(ref iso) = ts
            && count <= 20
        {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: format!("download_time_{count}"),
                value: format!("{iso} | {} -> {}", trunc(src, 100), trunc(&target, 100)),
                offset: None,
            });
        }
        if *findings < MAX_FINDINGS {
            *findings += 1;
            out.findings.push(FindingDraft {
                title: format!("Browser download: {}", trunc(&target, 70)),
                category: "browser_artifact".to_string(),
                severity: Severity::Low,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Chrome download: source={src}, target={target}, bytes={total_bytes}, time={}",
                    ts.as_deref().unwrap_or("unknown")
                ),
                evidence: format!("{} -> {}", trunc(src, 100), trunc(&target, 100)),
                offset: None,
                extraction_hint: None,
            });
        }
    }
    if count > 0 {
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "download_entries".to_string(),
            value: count.to_string(),
            offset: None,
        });
    }
}

fn inspect_chrome_cookies(conn: &Connection, out: &mut AnalyzerOutput, findings: &mut usize) {
    // Intentionally NEVER select raw `value` or `encrypted_value` contents — presence only!
    let sql = "SELECT COALESCE(host_key, ''), COALESCE(name, ''), \
               COALESCE(length(value), 0) > 0 OR COALESCE(length(encrypted_value), 0) > 0, \
               COALESCE(is_secure, 0), COALESCE(is_httponly, 0), COALESCE(expires_utc, 0) \
               FROM cookies LIMIT ?1";
    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([MAX_ROWS_PER_TABLE as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
            r.get::<_, i64>(4)?,
            r.get::<_, i64>(5)?,
        ))
    }) else {
        return;
    };
    let mut domains = HashSet::new();
    let mut count = 0usize;
    for (host, name, present, _sec, _http, _exp) in rows.flatten() {
        count += 1;
        domains.insert(host.clone());
        if *findings < MAX_FINDINGS && count <= 10 {
            *findings += 1;
            out.findings.push(FindingDraft {
                title: format!("Browser cookie domain: {host} ({name})"),
                category: "browser_artifact".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Chrome cookie on domain '{host}', name='{name}', value={} (redacted by default).",
                    if present != 0 { "<present>" } else { "<empty>" }
                ),
                evidence: format!("host={host} name={name} value=<redacted>"),
                offset: None,
                extraction_hint: None,
            });
        }
    }
    if count > 0 {
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "cookie_count".to_string(),
            value: count.to_string(),
            offset: None,
        });
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "cookie_unique_domains".to_string(),
            value: domains.len().to_string(),
            offset: None,
        });
    }
}

fn inspect_firefox_places(conn: &Connection, out: &mut AnalyzerOutput, findings: &mut usize) {
    let sql = "SELECT url, COALESCE(title, ''), COALESCE(visit_count, 0), COALESCE(last_visit_date, 0) \
               FROM moz_places ORDER BY last_visit_date DESC LIMIT ?1";
    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([MAX_ROWS_PER_TABLE as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
        ))
    }) else {
        return;
    };
    let mut count = 0usize;
    for (url, title, visits, last_visit) in rows.flatten() {
        count += 1;
        let ts = prtime_us_to_iso8601(last_visit);
        if let Some(ref iso) = ts
            && count <= 20
        {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: format!("visit_time_{count}"),
                value: format!("{iso} | {}", trunc(&url, 160)),
                offset: None,
            });
        }
        if *findings < MAX_FINDINGS && count <= 10 {
            *findings += 1;
            out.findings.push(FindingDraft {
                title: format!("Browser history: {}", trunc(&url, 80)),
                category: "browser_artifact".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Firefox URL visited {visits} time(s) | Title: {} | Last visit: {}",
                    trunc(&title, 100),
                    ts.as_deref().unwrap_or("unknown")
                ),
                evidence: trunc(&url, 180),
                offset: None,
                extraction_hint: None,
            });
        }
    }
    if count > 0 {
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "history_entries".to_string(),
            value: count.to_string(),
            offset: None,
        });
    }
}

fn inspect_firefox_downloads(conn: &Connection, out: &mut AnalyzerOutput, findings: &mut usize) {
    let sql = "SELECT COALESCE(p.url, ''), COALESCE(a.content, ''), COALESCE(a.dateAdded, 0) \
               FROM moz_annos a \
               JOIN moz_anno_attributes attr ON a.anno_attribute_id = attr.id \
               LEFT JOIN moz_places p ON a.place_id = p.id \
               WHERE attr.name = 'downloads/destinationFileURI' \
               ORDER BY a.dateAdded DESC LIMIT ?1";
    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([MAX_ROWS_PER_TABLE as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
        ))
    }) else {
        return;
    };
    let mut count = 0usize;
    for (src, dest, date_added) in rows.flatten() {
        count += 1;
        let ts = prtime_us_to_iso8601(date_added);
        if let Some(ref iso) = ts
            && count <= 20
        {
            out.metadata.push(MetadataEntry {
                group: "browser".to_string(),
                key: format!("download_time_{count}"),
                value: format!("{iso} | {} -> {}", trunc(&src, 100), trunc(&dest, 100)),
                offset: None,
            });
        }
        if *findings < MAX_FINDINGS {
            *findings += 1;
            out.findings.push(FindingDraft {
                title: format!("Browser download: {}", trunc(&dest, 70)),
                category: "browser_artifact".to_string(),
                severity: Severity::Low,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Firefox download: source={src}, destination={dest}, time={}",
                    ts.as_deref().unwrap_or("unknown")
                ),
                evidence: format!("{} -> {}", trunc(&src, 100), trunc(&dest, 100)),
                offset: None,
                extraction_hint: None,
            });
        }
    }
    if count > 0 {
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "download_entries".to_string(),
            value: count.to_string(),
            offset: None,
        });
    }
}

fn inspect_firefox_cookies(conn: &Connection, out: &mut AnalyzerOutput, findings: &mut usize) {
    // Intentionally NEVER select raw `value` contents — presence only!
    let sql = "SELECT COALESCE(host, ''), COALESCE(name, ''), COALESCE(length(value), 0) > 0, \
               COALESCE(expiry, 0) FROM moz_cookies LIMIT ?1";
    let Ok(mut stmt) = conn.prepare(sql) else {
        return;
    };
    let Ok(rows) = stmt.query_map([MAX_ROWS_PER_TABLE as i64], |r| {
        Ok((
            r.get::<_, String>(0)?,
            r.get::<_, String>(1)?,
            r.get::<_, i64>(2)?,
            r.get::<_, i64>(3)?,
        ))
    }) else {
        return;
    };
    let mut domains = HashSet::new();
    let mut count = 0usize;
    for (host, name, present, expiry) in rows.flatten() {
        count += 1;
        domains.insert(host.clone());
        if *findings < MAX_FINDINGS && count <= 10 {
            *findings += 1;
            let exp_str = unix_secs_to_iso8601(expiry).unwrap_or_else(|| "session".to_string());
            out.findings.push(FindingDraft {
                title: format!("Browser cookie domain: {host} ({name})"),
                category: "browser_artifact".to_string(),
                severity: Severity::Info,
                confidence: Confidence::Confirmed,
                status: EvidenceStatus::Confirmed,
                description: format!(
                    "Firefox cookie on domain '{host}', name='{name}', value={} (redacted by default), expires={exp_str}.",
                    if present != 0 { "<present>" } else { "<empty>" }
                ),
                evidence: format!("host={host} name={name} value=<redacted>"),
                offset: None,
                extraction_hint: None,
            });
        }
    }
    if count > 0 {
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "cookie_count".to_string(),
            value: count.to_string(),
            offset: None,
        });
        out.metadata.push(MetadataEntry {
            group: "browser".to_string(),
            key: "cookie_unique_domains".to_string(),
            value: domains.len().to_string(),
            offset: None,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use viewpoint_core::{ArtifactId, InvestigationMode, Limits, identify::identify};

    fn ctx<'a>(
        name: &'a str,
        data: &'a [u8],
        id: &'a ArtifactId,
        ident: &'a viewpoint_core::Identification,
        limits: &'a Limits,
    ) -> AnalyzerContext<'a> {
        AnalyzerContext {
            id,
            name,
            data,
            identification: ident,
            depth: 0,
            decode_depth: 0,
            mode: InvestigationMode::Deep,
            limits,
        }
    }

    #[test]
    fn chrome_history_and_redacted_cookies() {
        let p = std::env::temp_dir().join("vp_test_chrome_hist.sqlite");
        let _ = fs::remove_file(&p);
        let conn = Connection::open(&p).unwrap();
        let webkit_ts = (1_705_320_000i64 + 11_644_473_600i64) * 1_000_000i64;
        conn.execute_batch(&format!(
            "CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_time INTEGER);
             INSERT INTO urls VALUES (1, 'https://example.org/ctf', 'CTF', 3, {webkit_ts});
             CREATE TABLE downloads (id INTEGER PRIMARY KEY, target_path TEXT, tab_url TEXT, start_time INTEGER, total_bytes INTEGER);
             CREATE TABLE downloads_url_chains (id INTEGER, url TEXT);
             INSERT INTO downloads VALUES (1, '/tmp/drop.exe', 'https://evil.example/page', {webkit_ts}, 420);
             INSERT INTO downloads_url_chains VALUES (1, 'https://evil.example/drop.exe');
             CREATE TABLE cookies (host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB, is_secure INTEGER, is_httponly INTEGER, expires_utc INTEGER);
             INSERT INTO cookies VALUES ('.example.org', 'session_id', 'SUPER_SECRET_RAW_COOKIE_VALUE', NULL, 1, 1, 0);"
        )).unwrap();
        drop(conn);
        let bytes = fs::read(&p).unwrap();
        let _ = fs::remove_file(&p);

        let id = ArtifactId("b1".to_string());
        let ident = identify(&bytes, "History");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out = BrowserSqliteAnalyzer.analyze(&ctx("History", &bytes, &id, &ident, &limits));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "visit_time_1" && m.value.contains("2024-01-15T12:00:00Z"))
        );
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "download_time_1" && m.value.contains("drop.exe"))
        );
        // MUST NEVER leak raw cookie value!
        for f in &out.findings {
            assert!(!f.description.contains("SUPER_SECRET_RAW_COOKIE_VALUE"));
            assert!(!f.evidence.contains("SUPER_SECRET_RAW_COOKIE_VALUE"));
        }
        assert!(
            out.findings
                .iter()
                .any(|f| f.description.contains("<present>"))
        );
    }

    #[test]
    fn firefox_places_and_cookies_redacted() {
        let p = std::env::temp_dir().join("vp_test_ff_places.sqlite");
        let _ = fs::remove_file(&p);
        let conn = Connection::open(&p).unwrap();
        let prtime = 1_705_320_000i64 * 1_000_000i64;
        conn.execute_batch(&format!(
            "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT, title TEXT, visit_count INTEGER, last_visit_date INTEGER);
             INSERT INTO moz_places VALUES (1, 'https://mozilla.example/home', 'Mozilla', 2, {prtime});
             CREATE TABLE moz_cookies (host TEXT, name TEXT, value TEXT, expiry INTEGER);
             INSERT INTO moz_cookies VALUES ('mozilla.example', 'sid', 'FF_SECRET_COOKIE_XYZ', 1800000000);"
        )).unwrap();
        drop(conn);
        let bytes = fs::read(&p).unwrap();
        let _ = fs::remove_file(&p);

        let id = ArtifactId("b2".to_string());
        let ident = identify(&bytes, "places.sqlite");
        let limits = Limits::for_mode(InvestigationMode::Deep);
        let out =
            BrowserSqliteAnalyzer.analyze(&ctx("places.sqlite", &bytes, &id, &ident, &limits));
        assert!(
            out.metadata
                .iter()
                .any(|m| m.key == "visit_time_1" && m.value.contains("mozilla.example"))
        );
        for f in &out.findings {
            assert!(!f.description.contains("FF_SECRET_COOKIE_XYZ"));
        }
    }
}
