use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use chrono::Utc;

use crate::entropy::entropy_profile;
use crate::error::ViewpointError;
use crate::hash::compute_hashes;
use crate::identify::identify;
use crate::model::{
    AnalysisRun, AnalyzerOutput, ArtifactId, ArtifactRecord, Confidence, EvidenceStatus, Finding,
    FormatCategory, Identification, InvestigationMode, InvestigationReport, Limits, ProgressEvent,
    Severity, SummaryAnswer, TransformationStep, UnresolvedItem,
};
use crate::strings::extract_strings_with_limit;

/// Read-only view of an artifact handed to every `Analyzer`.
pub struct AnalyzerContext<'a> {
    pub id: &'a ArtifactId,
    pub name: &'a str,
    pub data: &'a [u8],
    pub identification: &'a Identification,
    pub depth: usize,
    pub decode_depth: usize,
    pub mode: InvestigationMode,
    pub limits: &'a Limits,
}

/// Core analyzer interface. Every format/decoding/discovery module implements this trait.
pub trait Analyzer: Send + Sync {
    /// Stable short identifier (e.g., `"png"`, `"jpeg"`, `"decode"`, `"discovery"`).
    fn name(&self) -> &'static str;

    /// Return `true` when this analyzer should run on the given artifact.
    fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool;

    /// Execute read-only analysis and emit findings, metadata, structure, and child artifacts.
    fn analyze(&self, ctx: &AnalyzerContext<'_>) -> AnalyzerOutput;
}

/// Registry holding all enabled analyzers.
#[derive(Default)]
pub struct AnalyzerRegistry {
    analyzers: Vec<Box<dyn Analyzer>>,
}

impl AnalyzerRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register<A: Analyzer + 'static>(&mut self, analyzer: A) {
        self.analyzers.push(Box::new(analyzer));
    }

    #[must_use]
    pub fn names(&self) -> Vec<&'static str> {
        self.analyzers.iter().map(|a| a.name()).collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = &dyn Analyzer> {
        self.analyzers.iter().map(Box::as_ref)
    }
}

struct QueuedItem {
    id: ArtifactId,
    parent_id: Option<ArtifactId>,
    name: String,
    origin_path: Option<String>,
    data: Vec<u8>,
    depth: usize,
    decode_depth: usize,
    from_decode: bool,
    chain: Vec<TransformationStep>,
}

/// Optional post-pass executed on the assembled artifact/finding lists before finalizing verdict/summary.
pub type PostProcessor =
    Box<dyn Fn(&mut Vec<ArtifactRecord>, &mut Vec<Finding>, &mut usize) + Send + Sync>;

/// The recursive VIEWPOINT investigation engine.
pub struct Engine {
    registry: AnalyzerRegistry,
    post_processors: Vec<PostProcessor>,
}

impl Engine {
    #[must_use]
    pub fn new(registry: AnalyzerRegistry) -> Self {
        Self {
            registry,
            post_processors: Vec::new(),
        }
    }

    /// Attach a cross-artifact post-processor executed after recursive extraction finishes.
    #[must_use]
    pub fn with_post_processor(mut self, pp: PostProcessor) -> Self {
        self.post_processors.push(pp);
        self
    }

    #[must_use]
    pub fn registry(&self) -> &AnalyzerRegistry {
        &self.registry
    }

    /// Investigate a file on disk without modifying it.
    pub fn investigate_path(
        &self,
        path: &Path,
        mode: InvestigationMode,
        cancel: Option<&AtomicBool>,
        on_progress: Option<&(dyn Fn(ProgressEvent) + Sync)>,
    ) -> Result<InvestigationReport, ViewpointError> {
        let limits = Limits::for_mode(mode);
        let file = fs::File::open(path).map_err(|source| ViewpointError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let meta = file.metadata().map_err(|source| ViewpointError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if !meta.is_file() {
            return Err(ViewpointError::Io {
                path: path.display().to_string(),
                source: std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "path is not a regular file",
                ),
            });
        }
        let mut data = Vec::new();
        file.take(limits.max_artifact_bytes.saturating_add(1))
            .read_to_end(&mut data)
            .map_err(|source| ViewpointError::Io {
                path: path.display().to_string(),
                source,
            })?;
        if data.len() as u64 > limits.max_artifact_bytes {
            return Err(ViewpointError::SizeLimitExceeded {
                actual: data.len() as u64,
                limit: limits.max_artifact_bytes,
            });
        }
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("artifact")
            .to_string();
        let origin = Some(path.display().to_string());
        Ok(self.investigate_bytes(&name, origin, data, mode, cancel, on_progress))
    }

    /// Investigate an in-memory artifact through the full recursive loop.
    pub fn investigate_bytes(
        &self,
        root_name: &str,
        root_path: Option<String>,
        data: Vec<u8>,
        mode: InvestigationMode,
        cancel: Option<&AtomicBool>,
        on_progress: Option<&(dyn Fn(ProgressEvent) + Sync)>,
    ) -> InvestigationReport {
        let started_wall = Utc::now();
        let start = Instant::now();
        let limits = Limits::for_mode(mode);

        let mut queue: VecDeque<QueuedItem> = VecDeque::new();
        let mut seen_hashes: HashSet<String> = HashSet::new();
        let mut queued_hashes: HashSet<String> = HashSet::new();
        let mut artifacts: Vec<ArtifactRecord> = Vec::new();
        let mut findings: Vec<Finding> = Vec::new();
        let mut unresolved: Vec<UnresolvedItem> = Vec::new();
        let mut analyses_run: Vec<AnalysisRun> = Vec::new();
        let mut limits_hit: Vec<String> = Vec::new();
        let mut total_extracted_bytes: u64 = 0;
        let mut next_artifact_num: usize = 1;
        let mut next_finding_num: usize = 1;

        if data.is_empty() {
            unresolved.push(UnresolvedItem {
                artifact_id: ArtifactId("A0001".to_string()),
                analyzer: "engine".to_string(),
                reason: "Empty (0-byte) file; no contents to inspect".to_string(),
                offset: Some(0),
                limit_hit: false,
            });
        }

        queue.push_back(QueuedItem {
            id: ArtifactId("A0001".to_string()),
            parent_id: None,
            name: root_name.to_string(),
            origin_path: root_path.clone(),
            data,
            depth: 0,
            decode_depth: 0,
            from_decode: false,
            chain: Vec::new(),
        });

        while let Some(item) = queue.pop_front() {
            if cancel.is_some_and(|c| c.load(Ordering::Relaxed)) {
                limits_hit.push("Analysis cancelled by user".to_string());
                unresolved.push(UnresolvedItem {
                    artifact_id: item.id.clone(),
                    analyzer: "engine".to_string(),
                    reason: "Cancelled before completion".to_string(),
                    offset: None,
                    limit_hit: true,
                });
                break;
            }
            if start.elapsed() >= limits.max_duration() {
                let msg = format!("Time budget reached ({} ms)", limits.max_time_ms);
                push_unique(&mut limits_hit, msg.clone());
                unresolved.push(UnresolvedItem {
                    artifact_id: item.id.clone(),
                    analyzer: "engine".to_string(),
                    reason: msg,
                    offset: None,
                    limit_hit: true,
                });
                break;
            }

            let hashes = compute_hashes(&item.data);
            if !seen_hashes.insert(hashes.sha256.clone()) {
                continue;
            }

            let mut identification = identify(&item.data, &item.name);
            // Derived artifacts use generated names (e.g. `foo.png.trailing_at_123`, `stdin.base64`),
            // so extension mismatch is only meaningful on the root artifact.
            if item.depth > 0 {
                identification.extension_mismatch = None;
            }
            let entropy = entropy_profile(&item.data);
            let max_utf16_bytes = limits.max_artifact_bytes as usize;
            let max_retained_bytes = 64 * 1024 * 1024;
            let (strings, utf16_skipped) = extract_strings_with_limit(
                &item.data,
                4,
                limits.max_strings_per_artifact,
                max_utf16_bytes,
            );
            if utf16_skipped {
                let msg = format!(
                    "UTF-16 string scan limit ({} MiB) exceeded",
                    max_utf16_bytes / (1024 * 1024)
                );
                push_unique(&mut limits_hit, msg.clone());
                unresolved.push(UnresolvedItem {
                    artifact_id: item.id.clone(),
                    analyzer: "strings".to_string(),
                    reason: format!("{msg} on '{}'", item.name),
                    offset: None,
                    limit_hit: true,
                });
            }
            let text_preview = if crate::identify::is_mostly_printable_utf8(
                &item.data[..item.data.len().min(4096)],
            ) {
                let end = item.data.len().min(2048);
                Some(String::from_utf8_lossy(&item.data[..end]).into_owned())
            } else {
                None
            };
            let retain_bytes = item.data.len() <= max_retained_bytes;
            if !retain_bytes {
                // Only affects in-memory hex-view browsing; full analysis still ran on the artifact.
                let msg = format!(
                    "Hex-view byte retention limit ({} MiB) exceeded",
                    max_retained_bytes / (1024 * 1024)
                );
                push_unique(&mut limits_hit, msg.clone());
            }

            let mut record = ArtifactRecord {
                id: item.id.clone(),
                parent_id: item.parent_id.clone(),
                name: item.name.clone(),
                origin_path: item.origin_path.clone(),
                size: item.data.len() as u64,
                depth: item.depth,
                hashes,
                identification: identification.clone(),
                entropy: entropy.clone(),
                transformation_chain: item.chain.clone(),
                metadata: Vec::new(),
                structure: Vec::new(),
                strings_count: strings.total_count,
                sample_strings: strings.hits,
                indicators: strings.indicators,
                text_preview,
                retained_bytes: None,
            };

            // Built-in core observations
            if let Some(mismatch) = &identification.extension_mismatch {
                let sev = if identification.primary.category == FormatCategory::Executable {
                    Severity::High
                } else {
                    Severity::Medium
                };
                findings.push(Finding {
                    id: format!("F{:04}", next_finding_num),
                    artifact_id: item.id.clone(),
                    title: "File extension mismatch".to_string(),
                    category: "identity".to_string(),
                    severity: sev,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Confirmed,
                    description: mismatch.clone(),
                    evidence: identification.primary.evidence.clone(),
                    offset: Some(0),
                    extraction_ref: None,
                    analyzer: "identify".to_string(),
                });
                next_finding_num += 1;
            }
            if item.from_decode && identification.primary.category == FormatCategory::Executable {
                let method = item
                    .chain
                    .last()
                    .map(|s| s.method.as_str())
                    .unwrap_or("decode");
                findings.push(Finding {
                    id: format!("F{:04}", next_finding_num),
                    artifact_id: item.id.clone(),
                    title: format!(
                        "Decoded payload is an executable ({})",
                        identification.primary.label
                    ),
                    category: "identity".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Decoding via {method} revealed an executable format ({}).",
                        identification.primary.label
                    ),
                    evidence: identification.primary.evidence.clone(),
                    offset: Some(0),
                    extraction_ref: None,
                    analyzer: "identify".to_string(),
                });
                next_finding_num += 1;
            }
            if identification.is_polyglot {
                let alt_names: Vec<String> = identification
                    .alternatives
                    .iter()
                    .filter(|d| d.confidence >= 80)
                    .map(|d| d.label.clone())
                    .collect();
                findings.push(Finding {
                    id: format!("F{:04}", next_finding_num),
                    artifact_id: item.id.clone(),
                    title: "Possible polyglot file".to_string(),
                    category: "identity".to_string(),
                    severity: Severity::High,
                    confidence: Confidence::High,
                    status: EvidenceStatus::Probable,
                    description: format!(
                        "Matches both {} and {}",
                        identification.primary.label,
                        alt_names.join(", ")
                    ),
                    evidence: identification.primary.evidence.clone(),
                    offset: Some(0),
                    extraction_ref: None,
                    analyzer: "identify".to_string(),
                });
                next_finding_num += 1;
            }
            if entropy.overall >= 7.5
                && item.data.len() >= 256
                && !is_normally_compressed_format(&identification.primary.id)
            {
                findings.push(Finding {
                    id: format!("F{:04}", next_finding_num),
                    artifact_id: item.id.clone(),
                    title: "High overall entropy".to_string(),
                    category: "entropy".to_string(),
                    severity: Severity::Low,
                    confidence: Confidence::Confirmed,
                    status: EvidenceStatus::Confirmed,
                    description: format!(
                        "Entropy is {:.3} bits/byte ({}). Data may be compressed, encrypted, or random.",
                        entropy.overall, entropy.classification
                    ),
                    evidence: format!("{} bytes analyzed across {} blocks", item.data.len(), entropy.blocks.len()),
                    offset: Some(0),
                    extraction_ref: None,
                    analyzer: "entropy".to_string(),
                });
                next_finding_num += 1;
            }
            let xor_steps: Vec<&TransformationStep> = item
                .chain
                .iter()
                .filter(|s| s.method.starts_with("xor_0x") || s.method.starts_with("rxor_"))
                .collect();
            let from_xor_guess = !xor_steps.is_empty();
            let high_scoring_xor =
                from_xor_guess && xor_steps.iter().all(|s| is_high_scoring_xor_step(s));
            for ind in &record.indicators {
                if ind.kind == "flag_pattern" || ind.kind == "secret_hint" {
                    // For heuristic XOR decodes, always allow known CTF flag prefixes
                    // and allow any well-formed NAME{...} flag when the decode is high-scoring.
                    if ind.kind == "flag_pattern" && from_xor_guess {
                        let lower = ind.value.to_ascii_lowercase();
                        let known_prefix = lower.starts_with("flag{")
                            || lower.starts_with("ctf{")
                            || lower.starts_with("ctflearn{")
                            || lower.starts_with("htb{")
                            || lower.starts_with("picoctf{")
                            || lower.starts_with("thm{");
                        let well_formed_high_score =
                            high_scoring_xor && crate::strings::is_valid_flag_token(&ind.value);
                        if !known_prefix && !well_formed_high_score {
                            continue;
                        }
                    }
                    findings.push(Finding {
                        id: format!("F{:04}", next_finding_num),
                        artifact_id: item.id.clone(),
                        title: if ind.kind == "flag_pattern" {
                            "Flag-like token detected".to_string()
                        } else {
                            "Potential secret/credential string".to_string()
                        },
                        category: "indicator".to_string(),
                        severity: if ind.kind == "flag_pattern" {
                            Severity::Info
                        } else {
                            Severity::Medium
                        },
                        confidence: Confidence::High,
                        status: EvidenceStatus::Confirmed,
                        description: format!("Observed {} inside extracted strings.", ind.kind),
                        evidence: ind.value.clone(),
                        offset: ind.offset,
                        extraction_ref: None,
                        analyzer: "strings".to_string(),
                    });
                    next_finding_num += 1;
                }
            }

            // Run applicable registered analyzers
            let ctx = AnalyzerContext {
                id: &item.id,
                name: &item.name,
                data: &item.data,
                identification: &identification,
                depth: item.depth,
                decode_depth: item.decode_depth,
                mode,
                limits: &limits,
            };

            let applicable: Vec<&dyn Analyzer> = self
                .registry
                .iter()
                .filter(|a| a.applies_to(&ctx))
                .collect();

            // Run independent analyzers in parallel for non-trivial artifacts,
            // merging outputs in exact deterministic registry order.
            let run_results: Vec<(&dyn Analyzer, AnalyzerOutput, u64)> =
                if applicable.len() >= 2 && item.data.len() >= 32 * 1024 {
                    if let Some(cb) = on_progress {
                        cb(ProgressEvent {
                            artifacts_done: artifacts.len(),
                            artifacts_queued: queue.len(),
                            findings_count: findings.len(),
                            current_artifact: item.name.clone(),
                            current_analyzer: format!("parallel({} analyzers)", applicable.len()),
                            elapsed_ms: start.elapsed().as_millis() as u64,
                        });
                    }
                    let workers = std::thread::available_parallelism()
                        .map(std::num::NonZeroUsize::get)
                        .unwrap_or(2)
                        .clamp(1, 8)
                        .min(applicable.len());
                    let next_idx = std::sync::atomic::AtomicUsize::new(0);
                    let mut collected: Vec<(usize, &dyn Analyzer, AnalyzerOutput, u64)> =
                        std::thread::scope(|scope| {
                            let handles: Vec<_> = (0..workers)
                                .map(|_| {
                                    let applicable_ref = &applicable;
                                    let next_idx_ref = &next_idx;
                                    let ctx_ref = &ctx;
                                    scope.spawn(move || {
                                        let mut local = Vec::new();
                                        loop {
                                            let idx = next_idx_ref
                                                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                                            if idx >= applicable_ref.len() {
                                                break;
                                            }
                                            let analyzer = applicable_ref[idx];
                                            let t0 = Instant::now();
                                            let output = analyzer.analyze(ctx_ref);
                                            let ms = t0.elapsed().as_millis() as u64;
                                            local.push((idx, analyzer, output, ms));
                                        }
                                        local
                                    })
                                })
                                .collect();
                            let mut all = Vec::with_capacity(applicable.len());
                            for h in handles {
                                if let Ok(mut local) = h.join() {
                                    all.append(&mut local);
                                }
                            }
                            all
                        });
                    collected.sort_by_key(|(idx, _, _, _)| *idx);
                    collected
                        .into_iter()
                        .map(|(_, analyzer, output, ms)| (analyzer, output, ms))
                        .collect()
                } else {
                    let mut sequential = Vec::with_capacity(applicable.len());
                    for analyzer in applicable {
                        if let Some(cb) = on_progress {
                            cb(ProgressEvent {
                                artifacts_done: artifacts.len(),
                                artifacts_queued: queue.len(),
                                findings_count: findings.len(),
                                current_artifact: item.name.clone(),
                                current_analyzer: analyzer.name().to_string(),
                                elapsed_ms: start.elapsed().as_millis() as u64,
                            });
                        }
                        let t0 = Instant::now();
                        let output = analyzer.analyze(&ctx);
                        let ms = t0.elapsed().as_millis() as u64;
                        sequential.push((analyzer, output, ms));
                    }
                    sequential
                };

            for (analyzer, output, run_ms) in run_results {
                let mut extracted_count = 0usize;
                let mut hint_to_id: BTreeMap<String, ArtifactId> = BTreeMap::new();

                record.metadata.extend(output.metadata);
                record.structure.extend(output.structure);
                for ind in output.indicators {
                    if !record
                        .indicators
                        .iter()
                        .any(|e| e.kind == ind.kind && e.value == ind.value)
                    {
                        record.indicators.push(ind);
                    }
                }
                if record.text_preview.is_none() && output.text_preview.is_some() {
                    record.text_preview = output.text_preview;
                }

                for u in output.unresolved {
                    if u.limit_hit {
                        push_unique(&mut limits_hit, u.reason.clone());
                    }
                    unresolved.push(UnresolvedItem {
                        artifact_id: item.id.clone(),
                        analyzer: analyzer.name().to_string(),
                        reason: u.reason,
                        offset: u.offset,
                        limit_hit: u.limit_hit,
                    });
                }

                for child in output.extracted {
                    let next_depth = item.depth + 1;
                    let next_decode = if child.is_decode_step {
                        item.decode_depth + 1
                    } else {
                        item.decode_depth
                    };
                    if next_depth > limits.max_depth {
                        let msg = format!("Max recursion depth ({}) reached", limits.max_depth);
                        push_unique(&mut limits_hit, msg.clone());
                        unresolved.push(UnresolvedItem {
                            artifact_id: item.id.clone(),
                            analyzer: analyzer.name().to_string(),
                            reason: format!("{msg} before extracting '{}'", child.name),
                            offset: child.step.offset,
                            limit_hit: true,
                        });
                        continue;
                    }
                    if child.is_decode_step && next_decode > limits.max_decode_chain {
                        let msg = format!(
                            "Max decode chain depth ({}) reached",
                            limits.max_decode_chain
                        );
                        push_unique(&mut limits_hit, msg.clone());
                        unresolved.push(UnresolvedItem {
                            artifact_id: item.id.clone(),
                            analyzer: analyzer.name().to_string(),
                            reason: format!("{msg} before decoding '{}'", child.name),
                            offset: child.step.offset,
                            limit_hit: true,
                        });
                        continue;
                    }
                    if artifacts.len() + queue.len() >= limits.max_artifacts {
                        let msg = format!("Max artifact count ({}) reached", limits.max_artifacts);
                        push_unique(&mut limits_hit, msg.clone());
                        unresolved.push(UnresolvedItem {
                            artifact_id: item.id.clone(),
                            analyzer: analyzer.name().to_string(),
                            reason: format!("{msg} before extracting '{}'", child.name),
                            offset: child.step.offset,
                            limit_hit: true,
                        });
                        continue;
                    }
                    let child_len = child.data.len() as u64;
                    if child_len > limits.max_artifact_bytes
                        || total_extracted_bytes.saturating_add(child_len)
                            > limits.max_total_extracted_bytes
                    {
                        let msg = format!(
                            "Max extracted byte budget ({} bytes) reached",
                            limits.max_total_extracted_bytes
                        );
                        push_unique(&mut limits_hit, msg.clone());
                        unresolved.push(UnresolvedItem {
                            artifact_id: item.id.clone(),
                            analyzer: analyzer.name().to_string(),
                            reason: format!("{msg} before extracting '{}'", child.name),
                            offset: child.step.offset,
                            limit_hit: true,
                        });
                        continue;
                    }

                    // Avoid queueing exact duplicates already seen or queued (cycle/dedup prevention).
                    let child_sha = crate::hash::sha256_hex(&child.data);
                    if seen_hashes.contains(&child_sha) || !queued_hashes.insert(child_sha) {
                        continue;
                    }

                    next_artifact_num += 1;
                    total_extracted_bytes = total_extracted_bytes.saturating_add(child_len);
                    let child_id = ArtifactId(format!("A{:04}", next_artifact_num));
                    hint_to_id.insert(child.name.clone(), child_id.clone());

                    let mut chain = item.chain.clone();
                    chain.push(child.step);

                    queue.push_back(QueuedItem {
                        id: child_id,
                        parent_id: Some(item.id.clone()),
                        name: child.name,
                        origin_path: None,
                        data: child.data,
                        depth: next_depth,
                        decode_depth: next_decode,
                        from_decode: child.is_decode_step,
                        chain,
                    });
                    extracted_count += 1;
                }

                let f_count = output.findings.len();
                for draft in output.findings {
                    let extraction_ref = draft
                        .extraction_hint
                        .as_ref()
                        .and_then(|h| hint_to_id.get(h).cloned());
                    findings.push(Finding {
                        id: format!("F{:04}", next_finding_num),
                        artifact_id: item.id.clone(),
                        title: draft.title,
                        category: draft.category,
                        severity: draft.severity,
                        confidence: draft.confidence,
                        status: draft.status,
                        description: draft.description,
                        evidence: draft.evidence,
                        offset: draft.offset,
                        extraction_ref,
                        analyzer: analyzer.name().to_string(),
                    });
                    next_finding_num += 1;
                }

                analyses_run.push(AnalysisRun {
                    artifact_id: item.id.clone(),
                    analyzer: analyzer.name().to_string(),
                    duration_ms: run_ms,
                    findings_count: f_count,
                    extracted_count,
                    status: "ok".to_string(),
                });
            }

            if retain_bytes {
                record.retained_bytes = Some(item.data);
            }
            artifacts.push(record);
        }

        // Run registered cross-artifact post-processors (e.g., OpenSSL Salted__ auto-decrypt).
        for pp in &self.post_processors {
            pp(&mut artifacts, &mut findings, &mut next_finding_num);
        }

        // Correlate, deduplicate, and rank findings (confirmed facts & high severity first).
        correlate_cross_artifact_drops(&artifacts, &mut findings, &mut next_finding_num);
        deduplicate_and_rank_findings(&artifacts, &mut findings);
        let summary = build_summary(&artifacts, &findings, &unresolved, &limits_hit);

        let mut stats = BTreeMap::new();
        stats.insert("artifacts".to_string(), artifacts.len());
        stats.insert(
            "extracted_artifacts".to_string(),
            artifacts.len().saturating_sub(1),
        );
        stats.insert("findings".to_string(), findings.len());
        stats.insert("unresolved".to_string(), unresolved.len());
        stats.insert("analyses_run".to_string(), analyses_run.len());
        stats.insert("limits_hit".to_string(), limits_hit.len());

        let timeline = crate::timeline::build_timeline(&artifacts, &findings);
        stats.insert("timeline".to_string(), timeline.len());
        let finished_wall = Utc::now();
        InvestigationReport {
            version: env!("CARGO_PKG_VERSION").to_string(),
            mode,
            started_at: started_wall.to_rfc3339(),
            finished_at: finished_wall.to_rfc3339(),
            duration_ms: start.elapsed().as_millis() as u64,
            root_name: root_name.to_string(),
            root_path,
            limits_used: limits,
            limits_hit,
            summary,
            artifacts,
            findings,
            unresolved,
            analyses_run,
            stats,
            timeline,
        }
    }
}

fn correlate_cross_artifact_drops(
    artifacts: &[ArtifactRecord],
    findings: &mut Vec<Finding>,
    next_finding_num: &mut usize,
) {
    // Map artifact id -> highest finding severity on that artifact (excluding correlation findings).
    let mut max_sev: std::collections::HashMap<&str, Severity> = std::collections::HashMap::new();
    for f in findings.iter() {
        if f.category == "correlation" {
            continue;
        }
        let entry = max_sev
            .entry(f.artifact_id.0.as_str())
            .or_insert(f.severity);
        if f.severity > *entry {
            *entry = f.severity;
        }
    }

    let mut emitted = std::collections::HashSet::new();
    let mut added = Vec::new();
    for child in artifacts {
        let Some(parent_id) = child.parent_id.as_ref() else {
            continue;
        };
        let is_exec_or_script = matches!(
            child.identification.primary.category,
            FormatCategory::Executable | FormatCategory::Code
        ) || {
            let nl = child.name.to_ascii_lowercase();
            [".exe", ".dll", ".elf", ".ps1", ".sh", ".bat", ".vbs", ".js"]
                .iter()
                .any(|ext| nl.ends_with(ext))
        };
        if !is_exec_or_script {
            continue;
        }
        let Some(&child_sev) = max_sev.get(child.id.0.as_str()) else {
            continue;
        };
        let Some(&parent_sev) = max_sev.get(parent_id.0.as_str()) else {
            continue;
        };
        if child_sev < Severity::Medium || parent_sev < Severity::Low {
            continue;
        }
        let Some(parent) = artifacts.iter().find(|a| &a.id == parent_id) else {
            continue;
        };
        if !emitted.insert((parent_id.0.clone(), child.id.0.clone())) {
            continue;
        }
        let combined_sev = if child_sev >= Severity::High || parent_sev >= Severity::High {
            Severity::Critical
        } else {
            Severity::High
        };
        let id = format!("F{:04}", *next_finding_num);
        *next_finding_num += 1;
        added.push(Finding {
            id,
            artifact_id: parent_id.clone(),
            title: format!(
                "Cross-artifact drop-and-flag chain: {} -> {}",
                parent.name, child.name
            ),
            category: "correlation".to_string(),
            severity: combined_sev,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: format!(
                "Artifact {} ('{}', max severity {}) dropped/extracted executable or script {} ('{}', max severity {}).",
                parent.id.0, parent.name, parent_sev, child.id.0, child.name, child_sev
            ),
            evidence: format!(
                "parent={} ({}), child={} ({})",
                parent.id.0, parent.name, child.id.0, child.name
            ),
            offset: child.transformation_chain.last().and_then(|s| s.offset),
            extraction_ref: Some(child.id.clone()),
            analyzer: "correlator".to_string(),
        });
    }
    findings.extend(added);
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn parse_xor_score(detail: &str) -> Option<i32> {
    let idx = detail.rfind(", score ")?;
    let rest = &detail[idx + 8..];
    let end = rest.find(')')?;
    rest[..end].trim().parse::<i32>().ok()
}

fn is_high_scoring_xor_step(step: &TransformationStep) -> bool {
    let Some(score) = parse_xor_score(&step.detail) else {
        return false;
    };
    if step.method.starts_with("xor_0x") {
        score >= 120
    } else if step.method.starts_with("rxor_") {
        score >= 6
    } else {
        false
    }
}

fn is_normally_compressed_format(id: &str) -> bool {
    matches!(
        id,
        "png"
            | "jpeg"
            | "gif"
            | "webp"
            | "avif"
            | "heic"
            | "zip"
            | "gzip"
            | "bzip2"
            | "xz"
            | "zstd"
            | "7z"
            | "rar"
            | "cab"
            | "mp4"
            | "mkv"
            | "avi"
            | "mov"
            | "webm"
            | "mp3"
            | "m4a"
            | "ogg"
            | "flac"
            | "docx"
            | "xlsx"
            | "pptx"
            | "odt"
            | "epub"
            | "jar"
            | "pdf"
    )
}

fn is_ancestor(
    ancestor_id: &str,
    descendant_id: &str,
    parent_map: &BTreeMap<&str, Option<&str>>,
) -> bool {
    let mut cur = parent_map.get(descendant_id).copied().flatten();
    let mut steps = 0usize;
    while let Some(pid) = cur {
        if pid == ancestor_id {
            return true;
        }
        steps += 1;
        if steps > 64 {
            break;
        }
        cur = parent_map.get(pid).copied().flatten();
    }
    false
}

fn deduplicate_and_rank_findings(artifacts: &[ArtifactRecord], findings: &mut Vec<Finding>) {
    // Merge findings targeting the same artifact, offset, and non-empty evidence
    // (as well as exact (artifact, title, offset, evidence) duplicates).
    let mut merged: Vec<Finding> = Vec::with_capacity(findings.len());
    let mut by_data: BTreeMap<(String, u64, String), usize> = BTreeMap::new();
    let mut by_embedded_off: BTreeMap<(String, u64), usize> = BTreeMap::new();
    let mut exact_seen: BTreeMap<(String, String, Option<u64>, String), usize> = BTreeMap::new();

    for f in findings.drain(..) {
        let exact_key = (
            f.artifact_id.0.clone(),
            f.title.clone(),
            f.offset,
            f.evidence.clone(),
        );
        if let Some(&idx) = exact_seen.get(&exact_key) {
            let existing = &mut merged[idx];
            if f.severity > existing.severity {
                existing.severity = f.severity;
            }
            if f.confidence > existing.confidence {
                existing.confidence = f.confidence;
            }
            if existing.extraction_ref.is_none() {
                existing.extraction_ref = f.extraction_ref;
            }
            if !existing.analyzer.split('+').any(|a| a == f.analyzer) {
                existing.analyzer.push('+');
                existing.analyzer.push_str(&f.analyzer);
            }
            if !existing.description.contains(&f.description) {
                existing.description.push(' ');
                existing.description.push_str(&f.description);
            }
            continue;
        }
        if let Some(off) = f.offset
            && (f.category == "embedded" || f.title.starts_with("Trailing data"))
        {
            let emb_key = (f.artifact_id.0.clone(), off);
            if let Some(&idx) = by_embedded_off.get(&emb_key) {
                let existing = &mut merged[idx];
                if f.severity > existing.severity {
                    existing.severity = f.severity;
                }
                if f.confidence > existing.confidence {
                    existing.confidence = f.confidence;
                }
                if existing.extraction_ref.is_none() {
                    existing.extraction_ref = f.extraction_ref;
                }
                if !existing.analyzer.split('+').any(|a| a == f.analyzer) {
                    existing.analyzer.push('+');
                    existing.analyzer.push_str(&f.analyzer);
                }
                if existing.title != f.title && !existing.title.contains(&f.title) {
                    existing.title = format!("{} + {}", existing.title, f.title);
                }
                if !existing.description.contains(&f.description) {
                    existing.description.push(' ');
                    existing.description.push_str(&f.description);
                }
                continue;
            }
            by_embedded_off.insert(emb_key, merged.len());
        }
        if let Some(off) = f.offset
            && !f.evidence.is_empty()
        {
            let key = (f.artifact_id.0.clone(), off, f.evidence.clone());
            if let Some(&idx) = by_data.get(&key) {
                let existing = &mut merged[idx];
                if f.severity > existing.severity {
                    existing.severity = f.severity;
                }
                if f.confidence > existing.confidence {
                    existing.confidence = f.confidence;
                }
                if existing.extraction_ref.is_none() {
                    existing.extraction_ref = f.extraction_ref;
                }
                if !existing.analyzer.split('+').any(|a| a == f.analyzer) {
                    existing.analyzer.push('+');
                    existing.analyzer.push_str(&f.analyzer);
                }
                if existing.title != f.title && !existing.description.contains(&f.title) {
                    existing.description.push_str(" Also noted: ");
                    existing.description.push_str(&f.title);
                    existing.description.push('.');
                }
                continue;
            }
            by_data.insert(key, merged.len());
        }
        exact_seen.insert(exact_key, merged.len());
        merged.push(f);
    }
    *findings = merged;

    // Cross-container deduplication: when an indicator/flag/secret finding with identical
    // (category, title, evidence) appears on both a container artifact and a descendant
    // artifact extracted from it (e.g., TAR and the file extracted from the TAR, or a ZIP/PNG/WAV
    // and its extracted child), keep only the deepest artifact's finding.
    let parent_map: BTreeMap<&str, Option<&str>> = artifacts
        .iter()
        .map(|a| (a.id.0.as_str(), a.parent_id.as_ref().map(|p| p.0.as_str())))
        .collect();
    let mut drop_indices = HashSet::new();
    let mut groups: BTreeMap<(&str, &str, &str), Vec<usize>> = BTreeMap::new();
    for (i, f) in findings.iter().enumerate() {
        if f.evidence.is_empty()
            || !matches!(
                f.category.as_str(),
                "indicator" | "credentials" | "flag" | "secret"
            )
        {
            continue;
        }
        groups
            .entry((f.category.as_str(), f.title.as_str(), f.evidence.as_str()))
            .or_default()
            .push(i);
    }
    for idxs in groups.into_values() {
        if idxs.len() < 2 {
            continue;
        }
        for &i in &idxs {
            for &j in &idxs {
                if i == j {
                    continue;
                }
                if is_ancestor(
                    findings[i].artifact_id.0.as_str(),
                    findings[j].artifact_id.0.as_str(),
                    &parent_map,
                ) {
                    drop_indices.insert(i);
                    break;
                }
            }
        }
    }
    if !drop_indices.is_empty() {
        let mut idx = 0usize;
        findings.retain(|_| {
            let keep = !drop_indices.contains(&idx);
            idx += 1;
            keep
        });
    }

    findings.sort_by(|a, b| {
        let a_fact = matches!(
            a.status,
            EvidenceStatus::Confirmed | EvidenceStatus::Extracted | EvidenceStatus::Decoded
        );
        let b_fact = matches!(
            b.status,
            EvidenceStatus::Confirmed | EvidenceStatus::Extracted | EvidenceStatus::Decoded
        );
        b.severity
            .cmp(&a.severity)
            .then(b_fact.cmp(&a_fact))
            .then(b.confidence.cmp(&a.confidence))
            .then(a.artifact_id.cmp(&b.artifact_id))
            .then(a.offset.cmp(&b.offset))
    });

    for (i, f) in findings.iter_mut().enumerate() {
        f.id = format!("F{:04}", i + 1);
    }
}

fn build_summary(
    artifacts: &[ArtifactRecord],
    findings: &[Finding],
    unresolved: &[UnresolvedItem],
    limits_hit: &[String],
) -> SummaryAnswer {
    let what_is_this = if let Some(root) = artifacts.first() {
        format!(
            "{} ({}, {} bytes, entropy {:.2} bits/byte, SHA-256 {})",
            root.identification.primary.label,
            root.identification.primary.mime,
            root.size,
            root.entropy.overall,
            &root.hashes.sha256[..16.min(root.hashes.sha256.len())]
        )
    } else {
        "No artifact analyzed".to_string()
    };

    let mut what_is_inside = Vec::new();
    if artifacts.len() > 1 {
        let mut children_by_parent: BTreeMap<&str, Vec<&ArtifactRecord>> = BTreeMap::new();
        for a in &artifacts[1..] {
            let parent = a.parent_id.as_ref().map_or("", |p| p.0.as_str());
            children_by_parent.entry(parent).or_default().push(a);
        }
        if let Some(root) = artifacts.first() {
            append_tree_lines(&root.id.0, "", &children_by_parent, &mut what_is_inside, 20);
        }
        if artifacts.len() > 21 {
            what_is_inside.push(format!(
                "... and {} more derived artifacts",
                artifacts.len() - 21
            ));
        }
    } else {
        what_is_inside.push("No embedded or decoded child artifacts discovered.".to_string());
    }

    let mut what_is_suspicious = Vec::new();
    for f in findings
        .iter()
        .filter(|f| f.severity >= Severity::Medium)
        .take(15)
    {
        what_is_suspicious.push(format!(
            "[{}] {} ({}) — {}",
            f.severity, f.title, f.status, f.description
        ));
    }
    if what_is_suspicious.is_empty() {
        what_is_suspicious.push("No medium/high/critical anomalies flagged.".to_string());
    }

    let mut what_could_not_be_opened = Vec::new();
    for l in limits_hit.iter().take(10) {
        what_could_not_be_opened.push(format!("Limit hit: {l}"));
    }
    for u in unresolved.iter().take(10) {
        if !u.limit_hit {
            what_could_not_be_opened.push(format!("{}: {}", u.analyzer, u.reason));
        }
    }
    if what_could_not_be_opened.is_empty() {
        what_could_not_be_opened.push("Nothing unresolved.".to_string());
    }

    SummaryAnswer {
        what_is_this,
        what_is_inside,
        what_is_suspicious,
        what_could_not_be_opened,
    }
}

fn append_tree_lines(
    parent_id: &str,
    prefix: &str,
    children: &BTreeMap<&str, Vec<&ArtifactRecord>>,
    out: &mut Vec<String>,
    limit: usize,
) {
    let Some(kids) = children.get(parent_id) else {
        return;
    };
    for (idx, a) in kids.iter().enumerate() {
        if out.len() >= limit {
            return;
        }
        let is_last = idx + 1 == kids.len();
        let branch = if is_last { "└── " } else { "├── " };
        let chain = a
            .transformation_chain
            .last()
            .map(|s| s.method.as_str())
            .unwrap_or("extracted");
        out.push(format!(
            "{prefix}{branch}{} {} ({}, {} bytes via {})",
            a.id, a.name, a.identification.primary.label, a.size, chain
        ));
        let next_prefix = if is_last {
            format!("{prefix}    ")
        } else {
            format!("{prefix}│   ")
        };
        append_tree_lines(&a.id.0, &next_prefix, children, out, limit);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{ExtractedArtifact, FindingDraft, TransformationStep};

    struct DuplicateChildAnalyzer {
        id: &'static str,
        payload: Vec<u8>,
        child_name: &'static str,
    }

    impl Analyzer for DuplicateChildAnalyzer {
        fn name(&self) -> &'static str {
            self.id
        }

        fn applies_to(&self, ctx: &AnalyzerContext<'_>) -> bool {
            ctx.depth == 0
        }

        fn analyze(&self, _ctx: &AnalyzerContext<'_>) -> AnalyzerOutput {
            let mut out = AnalyzerOutput::default();
            out.extracted.push(ExtractedArtifact {
                name: self.child_name.to_string(),
                data: self.payload.clone(),
                step: TransformationStep {
                    method: self.id.to_string(),
                    detail: "test extract".to_string(),
                    offset: Some(10),
                    length: Some(self.payload.len() as u64),
                },
                is_decode_step: false,
            });
            out.findings.push(FindingDraft {
                title: format!("Finding from {}", self.id),
                category: "test".to_string(),
                severity: if self.id == "b_dup" {
                    Severity::High
                } else {
                    Severity::Low
                },
                confidence: Confidence::High,
                status: EvidenceStatus::Confirmed,
                description: "Same offset & evidence".to_string(),
                evidence: "SHARED_BYTES".to_string(),
                offset: Some(10),
                extraction_hint: None,
            });
            out
        }
    }

    #[test]
    fn dedups_queued_children_merges_findings_and_builds_tree() {
        // Derived child starts with PNG magic but has `.txt` extension -> no mismatch!
        let child_png = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR".to_vec();
        let mut reg = AnalyzerRegistry::new();
        reg.register(DuplicateChildAnalyzer {
            id: "a_dup",
            payload: child_png.clone(),
            child_name: "derived.txt",
        });
        reg.register(DuplicateChildAnalyzer {
            id: "b_dup",
            payload: child_png,
            child_name: "derived_copy.txt",
        });
        let engine = Engine::new(reg);
        let report = engine.investigate_bytes(
            "root.bin",
            None,
            b"root payload".to_vec(),
            InvestigationMode::Default,
            None,
            None,
        );

        // Two analyzers emitted identical child bytes -> only 1 child queued/analyzed!
        assert_eq!(report.artifacts.len(), 2);
        // No extension mismatch on derived artifact with generated `.txt` name!
        assert!(
            report.artifacts[1]
                .identification
                .extension_mismatch
                .is_none()
        );
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.title == "File extension mismatch")
        );
        // Findings for the same offset + evidence were merged into one High finding!
        let shared: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.evidence == "SHARED_BYTES")
            .collect();
        assert_eq!(shared.len(), 1);
        assert_eq!(shared[0].severity, Severity::High);
        assert!(shared[0].analyzer.contains("a_dup") && shared[0].analyzer.contains("b_dup"));
        // Summary uses parent/child tree connector.
        assert!(
            report
                .summary
                .what_is_inside
                .iter()
                .any(|l| l.starts_with("└── A0002"))
        );
    }

    #[test]
    fn suppresses_high_entropy_finding_for_compressed_png() {
        // Pseudo-random bytes >= 256 prefixed with PNG magic -> identified as PNG, high entropy.
        let mut png = vec![0x89, b'P', b'N', b'G', b'\r', b'\n', 0x1a, b'\n'];
        let mut state: u32 = 0x1234_5678;
        for _ in 0..1024 {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            png.push((state >> 16) as u8);
        }
        let engine = Engine::new(AnalyzerRegistry::new());
        let report = engine.investigate_bytes(
            "photo.png",
            None,
            png,
            InvestigationMode::Default,
            None,
            None,
        );
        assert!(report.artifacts[0].entropy.overall >= 7.5);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.title == "High overall entropy")
        );
    }

    #[test]
    fn deduplicates_indicator_findings_to_deepest_descendant_only() {
        let mk = |id: &str, parent: Option<&str>, depth: usize| ArtifactRecord {
            id: ArtifactId(id.to_string()),
            parent_id: parent.map(|p| ArtifactId(p.to_string())),
            name: id.to_string(),
            origin_path: None,
            size: 10,
            depth,
            hashes: compute_hashes(b"x"),
            identification: identify(b"x", "x.bin"),
            entropy: entropy_profile(b"x"),
            transformation_chain: Vec::new(),
            metadata: Vec::new(),
            structure: Vec::new(),
            strings_count: 0,
            sample_strings: Vec::new(),
            indicators: Vec::new(),
            text_preview: None,
            retained_bytes: None,
        };
        let artifacts = vec![
            mk("A0001", None, 0),          // e.g. bundle.tar.xz
            mk("A0002", Some("A0001"), 1), // e.g. bundle.tar
            mk("A0003", Some("A0002"), 2), // e.g. nested/flag.txt
            mk("A0004", Some("A0002"), 2), // sibling file with same flag
        ];
        let mk_flag = |fid: &str, aid: &str| Finding {
            id: fid.to_string(),
            artifact_id: ArtifactId(aid.to_string()),
            title: "Flag-like pattern detected".to_string(),
            category: "indicator".to_string(),
            severity: Severity::High,
            confidence: Confidence::High,
            status: EvidenceStatus::Confirmed,
            description: "Matched flag".to_string(),
            evidence: "FLAG{deepest_only}".to_string(),
            offset: Some(0),
            extraction_ref: None,
            analyzer: "core.strings".to_string(),
        };
        let mut findings = vec![
            mk_flag("F1", "A0001"),
            mk_flag("F2", "A0002"),
            mk_flag("F3", "A0003"),
            mk_flag("F4", "A0004"),
        ];
        deduplicate_and_rank_findings(&artifacts, &mut findings);
        let ids: Vec<&str> = findings.iter().map(|f| f.artifact_id.0.as_str()).collect();
        // Ancestors A0001 and A0002 are dropped; both leaf siblings A0003 and A0004 are kept.
        assert_eq!(ids.len(), 2);
        assert!(ids.contains(&"A0003"));
        assert!(ids.contains(&"A0004"));
        assert!(!ids.contains(&"A0001"));
        assert!(!ids.contains(&"A0002"));
    }

    #[test]
    fn flag_pattern_indicator_has_info_severity() {
        let engine = Engine::new(AnalyzerRegistry::new());
        let report = engine.investigate_bytes(
            "notes.txt",
            None,
            b"found FLAG{not_high_severity} here\n".to_vec(),
            InvestigationMode::Default,
            None,
            None,
        );
        let flag_findings: Vec<&Finding> = report
            .findings
            .iter()
            .filter(|f| f.title == "Flag-like token detected")
            .collect();
        assert_eq!(flag_findings.len(), 1);
        assert_eq!(flag_findings[0].severity, Severity::Info);
    }

    #[test]
    fn xor_score_helper_distinguishes_high_and_low_scores() {
        let high_single = TransformationStep {
            method: "xor_0x5a".to_string(),
            detail: "Single-byte XOR candidate (key 0x5a, score 124)".to_string(),
            offset: Some(0),
            length: Some(64),
        };
        let low_single = TransformationStep {
            method: "xor_0x5a".to_string(),
            detail: "Single-byte XOR candidate (key 0x5a, score 115)".to_string(),
            offset: Some(0),
            length: Some(64),
        };
        let high_repeat = TransformationStep {
            method: "rxor_a53cf1".to_string(),
            detail: "Repeating-key XOR candidate (key 0xa53cf1, score 7)".to_string(),
            offset: Some(0),
            length: Some(128),
        };
        let low_repeat = TransformationStep {
            method: "rxor_a53cf1".to_string(),
            detail: "Repeating-key XOR candidate (key 0xa53cf1, score 5)".to_string(),
            offset: Some(0),
            length: Some(128),
        };
        let missing_score = TransformationStep {
            method: "xor_0x5a".to_string(),
            detail: "Single-byte XOR candidate".to_string(),
            offset: Some(0),
            length: Some(64),
        };
        assert!(is_high_scoring_xor_step(&high_single));
        assert!(!is_high_scoring_xor_step(&low_single));
        assert!(is_high_scoring_xor_step(&high_repeat));
        assert!(!is_high_scoring_xor_step(&low_repeat));
        assert!(!is_high_scoring_xor_step(&missing_score));
    }

    #[test]
    fn exact_duplicate_merge_keeps_max_severity() {
        let mk_art = |id: &str| ArtifactRecord {
            id: ArtifactId(id.to_string()),
            parent_id: None,
            name: "a.bin".to_string(),
            origin_path: None,
            size: 10,
            depth: 0,
            hashes: compute_hashes(b"x"),
            identification: identify(b"x", "a.bin"),
            entropy: entropy_profile(b"x"),
            transformation_chain: Vec::new(),
            metadata: Vec::new(),
            structure: Vec::new(),
            strings_count: 0,
            sample_strings: Vec::new(),
            indicators: Vec::new(),
            text_preview: None,
            retained_bytes: None,
        };
        let mut findings = vec![
            Finding {
                id: "F1".to_string(),
                artifact_id: ArtifactId("A0001".to_string()),
                title: "Same title".to_string(),
                category: "test".to_string(),
                severity: Severity::Low,
                confidence: Confidence::Low,
                status: EvidenceStatus::Probable,
                description: "First".to_string(),
                evidence: "EV".to_string(),
                offset: Some(12),
                extraction_ref: None,
                analyzer: "alpha".to_string(),
            },
            Finding {
                id: "F2".to_string(),
                artifact_id: ArtifactId("A0001".to_string()),
                title: "Same title".to_string(),
                category: "test".to_string(),
                severity: Severity::High,
                confidence: Confidence::High,
                status: EvidenceStatus::Confirmed,
                description: "Second".to_string(),
                evidence: "EV".to_string(),
                offset: Some(12),
                extraction_ref: Some(ArtifactId("A0002".to_string())),
                analyzer: "beta".to_string(),
            },
        ];
        deduplicate_and_rank_findings(&[mk_art("A0001")], &mut findings);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, Severity::High);
        assert_eq!(findings[0].confidence, Confidence::High);
        assert_eq!(
            findings[0].extraction_ref.as_ref().map(|a| a.0.as_str()),
            Some("A0002")
        );
        assert!(findings[0].analyzer.contains("alpha") && findings[0].analyzer.contains("beta"));
    }
}
