use crate::types::*;
use std::collections::{HashMap, HashSet};
use uuid::Uuid;

/// Correlate findings using the declared dependency edges.
///
/// A finding that depends (directly or transitively) on another failing finding
/// is a *symptom* of that more fundamental failure. Root causes are failing
/// findings with no failing upstream dependency. Every conclusion carries the
/// evidence identifiers of the root finding plus its symptoms, so the UI can
/// always show *why* the engine reached its conclusion.
pub fn correlate(report: &mut DiagnosticReport) {
    if report.findings.is_empty() {
        return;
    }

    // Build code -> indices. Findings describe problems, so every entry is a
    // failing observation from the correlation point of view.
    let mut by_code: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, f) in report.findings.iter().enumerate() {
        by_code.entry(f.code.clone()).or_default().push(idx);
    }

    let n = report.findings.len();
    // adjacency: upstream index -> downstream indices
    let mut upstream_of: Vec<Vec<usize>> = vec![Vec::new(); n];
    let mut downstream: Vec<Vec<usize>> = vec![Vec::new(); n];
    for (idx, f) in report.findings.iter().enumerate() {
        for dep in &f.dependencies {
            if let Some(upstream_indices) = by_code.get(dep) {
                for &u in upstream_indices {
                    if u == idx {
                        continue;
                    }
                    upstream_of[idx].push(u);
                    downstream[u].push(idx);
                }
            }
        }
    }

    // Transitive upstream reachability (bounded to avoid pathological graphs).
    let reachable_upstream = |start: usize| -> HashSet<usize> {
        let mut seen = HashSet::new();
        let mut stack: Vec<usize> = upstream_of[start].clone();
        let mut guard = 0usize;
        while let Some(node) = stack.pop() {
            guard += 1;
            if guard > 4096 {
                break;
            }
            if seen.insert(node) {
                stack.extend(upstream_of[node].iter().copied());
            }
        }
        seen
    };

    let upstream_sets: Vec<HashSet<usize>> = (0..n).map(reachable_upstream).collect();

    // Determine root candidates and transitive symptom sets.
    let mut roots: Vec<usize> = Vec::new();
    for (idx, upstream) in upstream_sets.iter().enumerate() {
        if upstream.is_empty() {
            roots.push(idx);
        }
    }

    // Sort roots by severity, then by number of downstream symptoms.
    roots.sort_by(|&a, &b| {
        let sa = report.findings[a].severity;
        let sb = report.findings[b].severity;
        sb.cmp(&sa)
            .then_with(|| downstream[b].len().cmp(&downstream[a].len()))
    });

    // Mark symptoms and attribute them to the nearest root in their upstream set.
    let root_set: HashSet<usize> = roots.iter().copied().collect();
    let mut symptom_lists: HashMap<usize, Vec<Uuid>> = HashMap::new();
    for (idx, upstream) in upstream_sets.iter().enumerate() {
        if root_set.contains(&idx) {
            report.findings[idx].is_root_cause = true;
            continue;
        }
        // The attributed root is the highest severity upstream root.
        let mut candidates: Vec<usize> = upstream
            .iter()
            .copied()
            .filter(|i| root_set.contains(i))
            .collect();
        candidates.sort_by_key(|&i| std::cmp::Reverse(report.findings[i].severity));
        if let Some(&root) = candidates.first() {
            report.findings[idx].symptom_of = Some(report.findings[root].id);
            symptom_lists
                .entry(root)
                .or_default()
                .push(report.findings[idx].id);
        }
    }

    // Build root cause explanations.
    let mut conclusions = Vec::new();
    for &root in &roots {
        let f = &report.findings[root];
        let symptoms = symptom_lists.get(&root).cloned().unwrap_or_default();
        let mut evidence_ids = f.evidence_ids.clone();
        let mut symptom_titles = Vec::new();
        for sid in &symptoms {
            if let Some(sf) = report.findings.iter().find(|x| x.id == *sid) {
                for e in &sf.evidence_ids {
                    if !evidence_ids.contains(e) {
                        evidence_ids.push(*e);
                    }
                }
                symptom_titles.push(sf.title.clone());
            }
        }

        // Confidence: a root supported by several independent downstream
        // symptoms is stronger than an isolated observation.
        let mut confidence = f.confidence;
        if symptoms.len() >= 2 && confidence == Confidence::Potential {
            confidence = Confidence::Probable;
        }
        if symptoms.len() >= 2 && confidence == Confidence::Probable {
            confidence = Confidence::Confirmed;
        }

        let mut explanation = format!(
            "'{}' is the most fundamental detected problem in this area. \
             Detection: {}.",
            f.title, f.detection_method
        );
        if !symptom_titles.is_empty() {
            explanation.push_str(&format!(
                " {} downstream observation(s) are consistent with this cause: {}.",
                symptom_titles.len(),
                symptom_titles.join("; ")
            ));
        }
        if let Some(cause) = &f.possible_cause {
            explanation.push_str(&format!(" Likely mechanism: {}.", cause));
        }

        conclusions.push(RootCause {
            finding_id: f.id,
            code: f.code.clone(),
            title: f.title.clone(),
            explanation,
            confidence,
            evidence_ids,
            symptom_finding_ids: symptoms,
        });
    }

    report.root_causes = conclusions;

    // Populate reverse links for the UI.
    let assignments: Vec<(usize, Uuid, Vec<Uuid>)> = report
        .findings
        .iter()
        .enumerate()
        .map(|(i, f)| (i, f.id, f.correlated_symptom_ids.clone()))
        .collect();
    for (root_idx, root_id, _) in assignments {
        let symptoms = symptom_lists.get(&root_idx).cloned().unwrap_or_default();
        if let Some(f) = report.findings.iter_mut().find(|x| x.id == root_id) {
            f.correlated_symptom_ids = symptoms;
        }
    }
}
