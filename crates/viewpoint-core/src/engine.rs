use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs;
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
    Identification, InvestigationMode, InvestigationReport, Limits, ProgressEvent, Severity,
    SummaryAnswer, TransformationStep, UnresolvedItem,
};
use crate::strings::extract_strings;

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
    chain: Vec<TransformationStep>,
}

/// The recursive VIEWPOINT investigation engine.
pub struct Engine {
    registry: AnalyzerRegistry,
}

impl Engine {
    #[must_use]
    pub fn new(registry: AnalyzerRegistry) -> Self {
        Self { registry }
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
        let meta = fs::metadata(path).map_err(|source| ViewpointError::Io {
            path: path.display().to_string(),
            source,
        })?;
        if meta.len() > limits.max_artifact_bytes {
            return Err(ViewpointError::SizeLimitExceeded {
                actual: meta.len(),
                limit: limits.max_artifact_bytes,
            });
        }
        let data = fs::read(path).map_err(|source| ViewpointError::Io {
            path: path.display().to_string(),
            source,
        })?;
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
        let mut artifacts: Vec<ArtifactRecord> = Vec::new();
        let mut findings: Vec<Finding> = Vec::new();
        let mut unresolved: Vec<UnresolvedItem> = Vec::new();
        let mut analyses_run: Vec<AnalysisRun> = Vec::new();
        let mut limits_hit: Vec<String> = Vec::new();
        let mut total_extracted_bytes: u64 = 0;
        let mut next_artifact_num: usize = 1;
        let mut next_finding_num: usize = 1;

        queue.push_back(QueuedItem {
            id: ArtifactId("A0001".to_string()),
            parent_id: None,
            name: root_name.to_string(),
            origin_path: root_path.clone(),
            data,
            depth: 0,
            decode_depth: 0,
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

            let identification = identify(&item.data, &item.name);
            let entropy = entropy_profile(&item.data);
            let strings = extract_strings(&item.data, 4, limits.max_strings_per_artifact);
            let text_preview = if crate::identify::is_mostly_printable_utf8(
                &item.data[..item.data.len().min(4096)],
            ) {
                let end = item.data.len().min(2048);
                Some(String::from_utf8_lossy(&item.data[..end]).into_owned())
            } else {
                None
            };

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
                retained_bytes: if item.data.len() <= 8 * 1024 * 1024 {
                    Some(item.data.clone())
                } else {
                    None
                },
            };

            // Built-in core observations
            if let Some(mismatch) = &identification.extension_mismatch {
                findings.push(Finding {
                    id: format!("F{:04}", next_finding_num),
                    artifact_id: item.id.clone(),
                    title: "File extension mismatch".to_string(),
                    category: "identity".to_string(),
                    severity: Severity::Medium,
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
            if entropy.overall >= 7.5 && item.data.len() >= 256 {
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
            for ind in &record.indicators {
                if ind.kind == "flag_pattern" || ind.kind == "secret_hint" {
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
                            Severity::High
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

            for analyzer in self.registry.iter() {
                if !analyzer.applies_to(&ctx) {
                    continue;
                }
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

                let run_start = Instant::now();
                let output = analyzer.analyze(&ctx);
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

                    // Avoid queueing exact duplicates already seen (cycle prevention).
                    let child_sha = crate::hash::sha256_hex(&child.data);
                    if seen_hashes.contains(&child_sha) {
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
                    duration_ms: run_start.elapsed().as_millis() as u64,
                    findings_count: f_count,
                    extracted_count,
                    status: "ok".to_string(),
                });
            }

            artifacts.push(record);
        }

        // Correlate, deduplicate, and rank findings (confirmed facts & high severity first).
        deduplicate_and_rank_findings(&mut findings);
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
        }
    }
}

fn push_unique(vec: &mut Vec<String>, item: String) {
    if !vec.contains(&item) {
        vec.push(item);
    }
}

fn deduplicate_and_rank_findings(findings: &mut Vec<Finding>) {
    let mut seen: HashSet<(String, String, Option<u64>, String)> = HashSet::new();
    findings.retain(|f| {
        seen.insert((
            f.artifact_id.0.clone(),
            f.title.clone(),
            f.offset,
            f.evidence.clone(),
        ))
    });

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
        for a in &artifacts[1..artifacts.len().min(21)] {
            let chain = a
                .transformation_chain
                .last()
                .map(|s| s.method.as_str())
                .unwrap_or("extracted");
            what_is_inside.push(format!(
                "{} {} ({}, {} bytes via {})",
                a.id, a.name, a.identification.primary.label, a.size, chain
            ));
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
