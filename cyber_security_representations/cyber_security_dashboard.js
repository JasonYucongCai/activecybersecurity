"use strict";

const MAX_REPORT_BYTES = 16 * 1024 * 1024;
const MAX_RENDERED_ITEMS = 500;
const MAX_LAB_EVENTS = 100;
const LAB_STORAGE_KEY = "iws.cyber_security.lab_simulation.v1";

const SCENARIOS = Object.freeze({
  simulated_login_burst: {
    title: "Simulated login burst",
    summary: "Synthetic repeated-login event against lab asset lab-honeypot-01.",
    response: [
      "Review the local authentication summary",
      "Preserve the synthetic evidence record",
      "Request operator review",
    ],
  },
  simulated_web_probe: {
    title: "Simulated honeypot web probe",
    summary: "Synthetic request-pattern event against lab asset lab-honeypot-01.",
    response: [
      "Annotate the isolated lab event",
      "Review the local service configuration",
      "Take no network action",
    ],
  },
  simulated_file_drop: {
    title: "Simulated file-drop indicator",
    summary: "Synthetic file-drop indicator; no file is created or opened.",
    response: [
      "Keep the sample inert",
      "Use the Rust CLI to hash an approved local sample",
      "Request operator review",
    ],
  },
});

const byId = (id) => document.getElementById(id);
const reportInput = byId("report-file");
const baselineInput = byId("baseline-file");
const currentInput = byId("current-file");
const reportStatus = byId("report-status");
const reportPanel = byId("report-panel");
const labStatus = byId("lab-status");

function setStatus(element, message, kind = "") {
  element.textContent = message;
  element.dataset.kind = kind;
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : 0;
}

function safeString(value, fallback = "") {
  return typeof value === "string" ? value : fallback;
}

async function readJsonFile(file) {
  if (!file) throw new Error("Choose a local JSON file first.");
  if (Number.isFinite(file.size) && file.size > MAX_REPORT_BYTES) {
    throw new Error(`The selected file exceeds the ${MAX_REPORT_BYTES}-byte limit.`);
  }

  const source = await file.text();
  try {
    return JSON.parse(source);
  } catch {
    throw new Error("The selected file is not valid JSON.");
  }
}

function classifyReport(report) {
  if (
    !isRecord(report)
    || report.schema_version !== "1.0"
    || report.tool !== "iws-cyber-security"
  ) {
    throw new Error("Unsupported IWS Cyber Security report.");
  }

  if (report.scope === "operator_selected_local_directory") {
    if (
      !isRecord(report.inventory)
      || !Array.isArray(report.inventory.warnings)
      || !Array.isArray(report.artifacts)
      || !Array.isArray(report.findings)
      || typeof report.complete !== "boolean"
      || typeof report.digest_sha256 !== "string"
    ) {
      throw new Error("Directory report is missing required inventory fields.");
    }
    return "directory";
  }

  if (report.scope === "operator_supplied_local_security_snapshot") {
    if (
      !isRecord(report.inventory)
      || !isRecord(report.host)
      || typeof report.host.os !== "string"
      || typeof report.host.architecture !== "string"
      || !Array.isArray(report.basic_layers)
      || !Array.isArray(report.advanced_modules)
      || !Array.isArray(report.findings)
      || !Array.isArray(report.metrics)
      || !isRecord(report.mitre)
      || !isRecord(report.sigma)
      || typeof report.complete !== "boolean"
      || typeof report.digest_sha256 !== "string"
    ) {
      throw new Error("Comprehensive review report is missing required result fields.");
    }
    return "review";
  }

  if (report.scope === "operator_supplied_local_host_snapshot") {
    if (
      !isRecord(report.host)
      || typeof report.host.os !== "string"
      || typeof report.host.architecture !== "string"
      || typeof report.snapshot_sha256 !== "string"
      || !isRecord(report.inventory)
      || !Array.isArray(report.inventory.warnings)
      || !Array.isArray(report.findings)
      || typeof report.complete !== "boolean"
      || typeof report.digest_sha256 !== "string"
    ) {
      throw new Error("Snapshot report is missing required host or inventory fields.");
    }
    return "snapshot";
  }

  if (
    report.scope === "operator_selected_local_pe_file"
    && Array.isArray(report.indicators)
    && Number.isSafeInteger(report.section_count)
    && typeof report.risk_score === "number"
    && typeof report.sha256 === "string"
  ) {
    return "pe";
  }

  if (
    Array.isArray(report.added)
    && Array.isArray(report.removed)
    && Array.isArray(report.changed)
    && Array.isArray(report.unverifiable)
    && Array.isArray(report.notes)
    && typeof report.baseline_digest_sha256 === "string"
    && typeof report.current_digest_sha256 === "string"
    && typeof report.digest_sha256 === "string"
    && Number.isSafeInteger(report.unchanged_count)
    && report.unchanged_count >= 0
    && typeof report.complete === "boolean"
  ) {
    return "diff";
  }

  throw new Error("The JSON file is not a supported directory, snapshot, comprehensive review, difference, or static-PE report.");
}

function resetReportDisplay() {
  reportPanel.hidden = true;
  byId("review-results").hidden = true;
  for (const id of ["metrics-summary", "mitre-summary", "sigma-summary"]) {
    byId(id).textContent = "";
  }
  for (const id of ["basic-layer-results", "advanced-module-results", "metric-results", "mitre-results", "sigma-results"]) {
    byId(id).replaceChildren();
  }
  byId("comparison-groups").hidden = true;
  byId("comparison-groups").replaceChildren();
  byId("comparison-note").hidden = true;
  byId("snapshot-info").hidden = true;
  byId("warnings-section").hidden = true;
  byId("findings-list").hidden = false;
  byId("findings-list").replaceChildren();
  byId("warnings-list").replaceChildren();
}

function setSummary({
  title,
  complete,
  itemLabel,
  itemCount,
  reviewCount,
  warningLabel,
  warningCount,
  source,
  digest,
}) {
  byId("report-title").textContent = title;
  byId("report-complete").textContent = complete ? "Complete" : "Incomplete";
  byId("item-label").textContent = itemLabel;
  byId("report-items").textContent = String(itemCount);
  byId("report-findings-count").textContent = String(reviewCount);
  byId("warning-label").textContent = warningLabel;
  byId("report-warnings-count").textContent = String(warningCount);
  byId("report-source").textContent = source;
  byId("report-digest").textContent = digest;
  reportPanel.hidden = false;
}

function appendEntry(list, badgeText, titleText, detailText = "", evidenceText = "") {
  const item = document.createElement("li");
  item.className = list.id === "lab-events" ? "ledger-entry" : "finding";

  const heading = document.createElement("div");
  heading.className = "finding-heading";
  const badge = document.createElement("span");
  badge.className = "badge";
  badge.textContent = badgeText;
  const title = document.createElement("strong");
  title.textContent = titleText;
  heading.append(badge, title);
  item.append(heading);

  if (evidenceText) {
    const evidence = document.createElement("code");
    evidence.textContent = evidenceText;
    item.append(evidence);
  }
  if (detailText) {
    const detail = document.createElement("p");
    detail.textContent = detailText;
    item.append(detail);
  }
  list.append(item);
}

function renderFindings(findings) {
  const list = byId("findings-list");
  list.replaceChildren();
  const visible = findings.slice(0, MAX_RENDERED_ITEMS);

  for (const finding of visible) {
    if (!isRecord(finding)) continue;
    const title = safeString(finding.title, safeString(finding.rule_id, "Review signal"));
    const severity = safeString(finding.severity, "review").toUpperCase();
    const evidenceParts = Array.isArray(finding.evidence)
      ? finding.evidence.filter((entry) => typeof entry === "string")
      : [safeString(finding.relative_path, "Evidence unavailable")];
    if (finding.rule_id) evidenceParts.push(`Rule: ${safeString(finding.rule_id)}`);
    if (finding.layer) evidenceParts.push(`Layer: ${safeString(finding.layer)}`);
    if (Array.isArray(finding.mitre_techniques) && finding.mitre_techniques.length) {
      evidenceParts.push(`ATT&CK: ${finding.mitre_techniques.filter((value) => typeof value === "string").join(", ")}`);
    }
    appendEntry(
      list,
      severity,
      title,
      safeString(finding.rationale, "No additional explanation."),
      evidenceParts.join(" · "),
    );
  }

  if (findings.length === 0) {
    appendEntry(list, "INFO", "No heuristic review signals were recorded.");
  } else if (findings.length > visible.length) {
    appendEntry(list, "LIMIT", `Showing ${visible.length} of ${findings.length} findings.`);
  }
}

function formatNumber(value, digits = 2) {
  return typeof value === "number" && Number.isFinite(value) ? value.toFixed(digits) : "n/a";
}

function renderLayerCards(elementId, entries) {
  const list = byId(elementId);
  list.replaceChildren();
  for (const entry of entries.slice(0, MAX_RENDERED_ITEMS)) {
    if (!isRecord(entry)) continue;
    const item = document.createElement("li");
    const card = document.createElement("article");
    card.className = "layer-card";
    const badge = document.createElement("span");
    badge.className = "layer-status";
    badge.dataset.status = safeString(entry.status, "unknown");
    badge.textContent = safeString(entry.status, "unknown").replaceAll("_", " ");
    const title = document.createElement("h4");
    title.textContent = safeString(entry.name, safeString(entry.id, "Analysis module"));
    const counts = document.createElement("p");
    counts.textContent = `${count(entry.records_seen ?? entry.records_reviewed)} records · ${count(entry.findings)} signals`;
    const details = document.createElement("p");
    const score = typeof entry.score === "number" && Number.isFinite(entry.score)
      ? ` · score ${formatNumber(entry.score, 1)}${entry.grade ? ` (${safeString(entry.grade)})` : ""}`
      : "";
    details.textContent = `${safeString(entry.summary, "No additional summary.")}${score}`;
    card.append(badge, title, counts, details);
    item.append(card);
    list.append(item);
  }
  if (entries.length === 0) appendEntry(list, "INFO", "No results were supplied.");
  if (entries.length > MAX_RENDERED_ITEMS) {
    appendEntry(list, "LIMIT", `Showing ${MAX_RENDERED_ITEMS} of ${entries.length} results.`);
  }
}

function renderMetricResults(metrics) {
  const list = byId("metric-results");
  list.replaceChildren();
  byId("metrics-summary").textContent = metrics.length
    ? `${metrics.filter((item) => item.anomalous || item.robust_anomalous).length} metric(s) crossed a supplied-baseline threshold. Scores are deterministic review signals, not verdicts.`
    : "Not available: this report did not include usable prior metric history.";
  for (const metric of metrics.slice(0, MAX_RENDERED_ITEMS)) {
    if (!isRecord(metric)) continue;
    const isAnomalous = metric.anomalous === true || metric.robust_anomalous === true;
    const zScore = metric.z_score_infinite === true
      ? "infinite"
      : formatNumber(metric.z_score);
    const robustScore = metric.modified_z_infinite === true
      ? "infinite"
      : formatNumber(metric.modified_z_score);
    appendEntry(
      list,
      isAnomalous ? "REVIEW" : "BASELINE",
      `${safeString(metric.metric, "metric")} = ${formatNumber(metric.value)}`,
      `${count(metric.sample_count)} prior samples · z ${zScore} · modified z ${robustScore} · percentile ${formatNumber(metric.percentile_rank, 1)}% · EWMA ${formatNumber(metric.ewma)} · trend ${formatNumber(metric.trend, 4)}${metric.explanation ? ` · ${safeString(metric.explanation)}` : ""}`,
    );
  }
  if (metrics.length === 0) appendEntry(list, "INFO", "No statistical results to display.");
  if (metrics.length > MAX_RENDERED_ITEMS) {
    appendEntry(list, "LIMIT", `Showing ${MAX_RENDERED_ITEMS} of ${metrics.length} metrics.`);
  }
}

function renderMitreResults(mitre) {
  const list = byId("mitre-results");
  list.replaceChildren();
  const techniques = isRecord(mitre) && Array.isArray(mitre.techniques) ? mitre.techniques : [];
  byId("mitre-summary").textContent = isRecord(mitre)
    ? `${count(mitre.mapped_findings)} finding(s) mapped to ${count(mitre.unique_techniques)} curated technique(s). No external ATT&CK lookup was used.`
    : "No static ATT&CK mapping was supplied.";
  for (const technique of techniques.slice(0, MAX_RENDERED_ITEMS)) {
    if (!isRecord(technique)) continue;
    appendEntry(
      list,
      safeString(technique.technique_id, "ATT&CK"),
      safeString(technique.technique_name, "Mapped technique"),
      `${safeString(technique.tactic_name, "Tactic")} (${safeString(technique.tactic_id, "unknown")}) · ${count(technique.finding_count)} finding(s)`,
    );
  }
  if (techniques.length === 0) appendEntry(list, "INFO", "No technique mappings were produced.");
}

function renderSigmaResults(sigma) {
  const list = byId("sigma-results");
  list.replaceChildren();
  const matches = isRecord(sigma) && Array.isArray(sigma.matches) ? sigma.matches : [];
  byId("sigma-summary").textContent = isRecord(sigma)
    ? `${count(sigma.records_reviewed)} evidence record(s) reviewed · ${count(sigma.match_count)} rule match(es)${sigma.matches_truncated ? " · displayed results capped" : ""}. Raw event and command text is not rendered.`
    : "No Sigma results were supplied.";
  for (const match of matches.slice(0, MAX_RENDERED_ITEMS)) {
    if (!isRecord(match)) continue;
    const techniques = Array.isArray(match.mitre_techniques)
      ? match.mitre_techniques.filter((value) => typeof value === "string").join(", ")
      : "";
    appendEntry(
      list,
      safeString(match.severity, "match").toUpperCase(),
      `${safeString(match.rule_id, "Sigma rule")} · ${safeString(match.title, "Rule match")}`,
      `Record ${count(match.record_index)} · ${safeString(match.event_category, "event")}${techniques ? ` · ATT&CK ${techniques}` : ""}`,
    );
  }
  if (matches.length === 0) appendEntry(list, "INFO", "No built-in Sigma rules matched the supplied records.");
  if (matches.length > MAX_RENDERED_ITEMS) {
    appendEntry(list, "LIMIT", `Showing ${MAX_RENDERED_ITEMS} of ${matches.length} matches.`);
  }
}

function warningText(warning) {
  if (typeof warning === "string") return warning;
  if (!isRecord(warning)) return "Unrecognized collection warning.";
  const code = safeString(warning.code, "collection_warning");
  const path = safeString(warning.relative_path);
  const detail = safeString(warning.message, safeString(warning.detail));
  return [code, path, detail].filter(Boolean).join(" · ");
}

function renderWarnings(warnings) {
  const section = byId("warnings-section");
  const list = byId("warnings-list");
  list.replaceChildren();
  section.hidden = warnings.length === 0;

  for (const warning of warnings.slice(0, MAX_RENDERED_ITEMS)) {
    appendEntry(list, "WARNING", warningText(warning));
  }
  if (warnings.length > MAX_RENDERED_ITEMS) {
    appendEntry(list, "LIMIT", `Showing ${MAX_RENDERED_ITEMS} of ${warnings.length} entries.`);
  }
}

function renderComparisonGroups(groups, unchangedCount = 0) {
  const container = byId("comparison-groups");
  container.replaceChildren();
  container.hidden = false;
  byId("findings-list").hidden = true;

  for (const name of ["Added", "Removed", "Changed", "Unverifiable", "Unchanged"]) {
    const paths = groups[name] || [];
    const section = document.createElement("section");
    const heading = document.createElement("h4");
    heading.textContent = name;
    const list = document.createElement("ul");
    list.className = "finding-list";
    section.append(heading, list);

    if (name === "Unchanged" && unchangedCount > 0 && paths.length === 0) {
      appendEntry(
        list,
        "INFO",
        `${unchangedCount} unchanged ${unchangedCount === 1 ? "path" : "paths"}.`,
      );
    } else if (paths.length === 0) {
      appendEntry(list, "INFO", "None.");
    } else {
      for (const path of paths.slice(0, MAX_RENDERED_ITEMS)) {
        appendEntry(list, name.toUpperCase(), safeString(path, "Invalid path entry."));
      }
      if (paths.length > MAX_RENDERED_ITEMS) {
        appendEntry(list, "LIMIT", `Showing ${MAX_RENDERED_ITEMS} of ${paths.length} paths.`);
      }
    }
    container.append(section);
  }
}

function inventoryCount(inventory, keys, fallback = 0) {
  const values = keys.map((key) => inventory[key]);
  if (values.every((value) => Number.isSafeInteger(value) && value >= 0)) {
    return values.reduce((total, value) => total + value, 0);
  }
  return fallback;
}

function showDirectoryReport(report, fileName) {
  byId("review-results").hidden = true;
  byId("snapshot-info").hidden = true;
  byId("comparison-note").hidden = true;
  byId("comparison-groups").hidden = true;
  byId("findings-list").hidden = false;
  setSummary({
    title: "Directory scan report",
    complete: report.complete,
    itemLabel: "Files inventoried",
    itemCount: count(report.inventory.files_seen) || report.artifacts.length,
    reviewCount: report.findings.length,
    warningLabel: "Collection warnings",
    warningCount: report.inventory.warnings.length,
    source: `Loaded local file: ${fileName}.`,
    digest: `Reported SHA-256 digest (not verified by this page): ${report.digest_sha256}`,
  });
  renderFindings(report.findings);
  renderWarnings(report.inventory.warnings);
}

function showSnapshotReport(report, fileName) {
  byId("review-results").hidden = true;
  byId("comparison-note").hidden = true;
  byId("comparison-groups").hidden = true;
  byId("findings-list").hidden = false;
  const records = inventoryCount(
    report.inventory,
    ["process_records", "persistence_entries", "firewall_profiles"],
    0,
  );
  const snapshotInfo = byId("snapshot-info");
  snapshotInfo.textContent = `Host: ${report.host.os} · ${report.host.architecture} · Input snapshot SHA-256: ${report.snapshot_sha256}`;
  snapshotInfo.hidden = false;
  setSummary({
    title: "Host snapshot report",
    complete: report.complete,
    itemLabel: "Evidence records",
    itemCount: records,
    reviewCount: report.findings.length,
    warningLabel: "Collection warnings",
    warningCount: report.inventory.warnings.length,
    source: `Loaded local file: ${fileName}.`,
    digest: `Reported report digest (not verified by this page): ${report.digest_sha256}`,
  });
  renderFindings(report.findings);
  renderWarnings(report.inventory.warnings);
}

function showReviewReport(report, fileName) {
  byId("review-results").hidden = false;
  byId("snapshot-info").hidden = false;
  byId("snapshot-info").textContent =
    `Host: ${safeString(report.host.os)} · ${safeString(report.host.architecture)} · Snapshot SHA-256: ${safeString(report.snapshot_sha256)}`;
  byId("comparison-note").hidden = true;
  byId("comparison-groups").hidden = true;
  byId("findings-list").hidden = false;

  const inventory = report.inventory;
  const records = [
    inventory.process_records,
    inventory.network_connections,
    inventory.persistence_entries,
    inventory.event_records,
  ].reduce((total, value) => total + count(value), 0);
  const warnings = Array.isArray(inventory.collection_warnings)
    ? inventory.collection_warnings
    : [];
  setSummary({
    title: "Comprehensive deterministic review",
    complete: report.complete,
    itemLabel: "Evidence records",
    itemCount: records,
    reviewCount: report.findings.length,
    warningLabel: "Coverage warnings",
    warningCount: warnings.length,
    source: `Loaded local file: ${fileName}. Basic layers and safe offline advanced modules are listed below.`,
    digest: `Reported report digest (not verified by this page): ${safeString(report.digest_sha256)}`,
  });
  renderLayerCards("basic-layer-results", report.basic_layers);
  renderLayerCards("advanced-module-results", report.advanced_modules);
  renderMetricResults(report.metrics);
  renderMitreResults(report.mitre);
  renderSigmaResults(report.sigma);
  renderFindings(report.findings);
  renderWarnings(warnings);
}

function showPeReport(report, fileName) {
  byId("review-results").hidden = true;
  byId("comparison-note").hidden = true;
  byId("comparison-groups").hidden = true;
  byId("findings-list").hidden = false;
  const sections = Array.isArray(report.sections) ? report.sections : [];
  const sectionCount = count(report.section_count) || sections.length;
  const indicators = Array.isArray(report.indicators) ? report.indicators : [];
  const suspiciousImportCount = Number.isSafeInteger(report.suspicious_import_count)
    ? count(report.suspicious_import_count)
    : (Array.isArray(report.suspicious_imports) ? report.suspicious_imports.length : 0);
  const findings = indicators.map((indicator) => {
    if (typeof indicator === "string") {
      return { title: indicator, severity: safeString(report.risk_level, "review") };
    }
    if (!isRecord(indicator)) return { title: "Static-analysis indicator" };
    return {
      title: safeString(indicator.title, safeString(indicator.type, "Static-analysis indicator")),
      severity: safeString(indicator.severity, safeString(report.risk_level, "review")),
      rationale: safeString(indicator.description, safeString(indicator.rationale, "Review this static indicator.")),
      evidence: Array.isArray(indicator.evidence) ? indicator.evidence : [],
    };
  });
  for (const imported of (Array.isArray(report.suspicious_imports) ? report.suspicious_imports : []).slice(0, MAX_RENDERED_ITEMS)) {
    if (!isRecord(imported)) continue;
    findings.push({
      title: `Suspicious import: ${safeString(imported.function, "unknown function")}`,
      severity: "review",
      rationale: `${safeString(imported.library, "Unknown library")} · ${safeString(imported.mitre_technique, "Technique not mapped")}`,
    });
  }
  for (const section of sections.slice(0, MAX_RENDERED_ITEMS)) {
    if (!isRecord(section)) continue;
    const flags = Array.isArray(section.flags) ? section.flags.join(", ") : safeString(section.flags);
    findings.push({
      title: `Section ${safeString(section.name, "unnamed")}`,
      severity: flags ? "review" : "info",
      rationale: `Entropy ${formatNumber(section.entropy)} · raw size ${count(section.raw_size)} bytes${flags ? ` · ${flags}` : ""}.`,
    });
  }
  const fileHash = safeString(report.sha256, "not supplied");
  const riskScore = typeof report.risk_score === "number" && Number.isFinite(report.risk_score)
    ? report.risk_score
    : 0;
  byId("snapshot-info").hidden = false;
  byId("snapshot-info").textContent =
    `Selected file: ${safeString(report.file_name, fileName)} · ${safeString(report.pe_format, "PE")} ${safeString(report.machine)} · SHA-256: ${fileHash} · Static inspection only; file not executed.`;
  setSummary({
    title: "Static PE report",
    complete: report.complete === true,
    itemLabel: "PE sections",
    itemCount: sectionCount,
    reviewCount: indicators.length + suspiciousImportCount,
    warningLabel: "Collection warnings",
    warningCount: 0,
    source: `Loaded local file: ${fileName} · ${count(report.file_size_bytes)} bytes · heuristic score ${formatNumber(riskScore, 3)}/1 (no verdict) · entropy mean/max ${formatNumber(report.mean_entropy)}/${formatNumber(report.max_entropy)} · ${count(report.import_count)} imports (${suspiciousImportCount} flagged) · ${count(report.high_entropy_sections)} high-entropy sections · ${count(report.rwx_sections)} writable/executable sections · ${count(report.unusual_sections)} unusual sections · ${count(report.overlay_bytes)} overlay bytes.`,
    digest: `Reported report digest (not verified by this page): ${safeString(report.digest_sha256)}`,
  });
  renderFindings(findings);
  renderWarnings([]);
}

function showDiffReport(report, fileName) {
  byId("review-results").hidden = true;
  byId("snapshot-info").hidden = true;
  byId("comparison-note").hidden = false;
  byId("comparison-note").textContent =
    "This page displays the saved diff digest but does not verify it. Use the Rust CLI for digest-verified report comparison.";
  const groups = {
    Added: report.added,
    Removed: report.removed,
    Changed: report.changed,
    Unverifiable: report.unverifiable,
    Unchanged: [],
  };
  const changedCount = report.added.length + report.removed.length + report.changed.length;
  const totalCount = changedCount + report.unverifiable.length + report.unchanged_count;
  setSummary({
    title: "Baseline difference report",
    complete: report.complete,
    itemLabel: "Compared paths",
    itemCount: totalCount,
    reviewCount: changedCount,
    warningLabel: "Unverifiable paths",
    warningCount: report.unverifiable.length,
    source: `Loaded local file: ${fileName}. Baseline: ${report.baseline_digest_sha256}; current: ${report.current_digest_sha256}.`,
    digest: `Reported diff digest (not verified by this page): ${report.digest_sha256}`,
  });
  renderComparisonGroups(groups, report.unchanged_count);
  renderWarnings(report.notes);
}

async function loadSelectedReport() {
  resetReportDisplay();
  const file = reportInput.files && reportInput.files[0];
  if (!file) {
    setStatus(reportStatus, "Choose a local report file first.", "error");
    return;
  }
  try {
    const report = await readJsonFile(file);
    const kind = classifyReport(report);
    if (kind === "directory") showDirectoryReport(report, file.name);
    else if (kind === "snapshot") showSnapshotReport(report, file.name);
    else if (kind === "review") showReviewReport(report, file.name);
    else if (kind === "pe") showPeReport(report, file.name);
    else showDiffReport(report, file.name);
    setStatus(reportStatus, `Loaded ${file.name}. Report data is displayed as text only.`, "success");
  } catch (error) {
    setStatus(reportStatus, error instanceof Error ? error.message : "The report could not be read.", "error");
  }
}

function artifactMap(report) {
  const artifacts = new Map();
  for (const artifact of report.artifacts) {
    if (!isRecord(artifact) || typeof artifact.relative_path !== "string") {
      throw new Error("A directory report contains an invalid artifact entry.");
    }
    if (artifacts.has(artifact.relative_path)) {
      throw new Error(`A directory report contains a duplicate path: ${artifact.relative_path}`);
    }
    artifacts.set(
      artifact.relative_path,
      typeof artifact.sha256 === "string" ? artifact.sha256 : null,
    );
  }
  return artifacts;
}

function compareDirectoryReports(baseline, current) {
  const baselineArtifacts = artifactMap(baseline);
  const currentArtifacts = artifactMap(current);
  const paths = [...new Set([...baselineArtifacts.keys(), ...currentArtifacts.keys()])].sort();
  const bothComplete = baseline.complete && current.complete;
  const groups = { Added: [], Removed: [], Changed: [], Unverifiable: [], Unchanged: [] };

  for (const path of paths) {
    const hasBaseline = baselineArtifacts.has(path);
    const hasCurrent = currentArtifacts.has(path);
    if (!hasBaseline && hasCurrent) {
      groups[bothComplete ? "Added" : "Unverifiable"].push(path);
    } else if (hasBaseline && !hasCurrent) {
      groups[bothComplete ? "Removed" : "Unverifiable"].push(path);
    } else {
      const oldHash = baselineArtifacts.get(path);
      const newHash = currentArtifacts.get(path);
      if (oldHash === null || newHash === null) groups.Unverifiable.push(path);
      else if (oldHash === newHash) groups.Unchanged.push(path);
      else groups.Changed.push(path);
    }
  }

  const complete = bothComplete && groups.Unverifiable.length === 0;
  return { groups, complete };
}

async function compareSelectedReports() {
  resetReportDisplay();
  const baselineFile = baselineInput.files && baselineInput.files[0];
  const currentFile = currentInput.files && currentInput.files[0];
  try {
    if (!baselineFile || !currentFile) {
      throw new Error("Choose both baseline and current JSON reports.");
    }
    const [baseline, current] = await Promise.all([
      readJsonFile(baselineFile),
      readJsonFile(currentFile),
    ]);
    if (classifyReport(baseline) !== "directory" || classifyReport(current) !== "directory") {
      throw new Error("Browser comparison accepts two directory scan reports only.");
    }

    const comparison = compareDirectoryReports(baseline, current);
    const groups = comparison.groups;
    const changedCount = groups.Added.length + groups.Removed.length + groups.Changed.length;
    const unchangedCount = groups.Unchanged.length;
    const unverifiableCount = groups.Unverifiable.length;
    const notes = [
      "Browser comparison uses the report hash fields as supplied; it does not verify either report digest.",
      "Use the Rust CLI compare command for digest-verified comparison.",
    ];
    if (!baseline.complete || !current.complete) {
      notes.push("At least one scan is incomplete; absence-based changes are reported as unverifiable.");
    }

    byId("snapshot-info").hidden = true;
    byId("comparison-note").hidden = false;
    byId("comparison-note").textContent =
      "Browser comparison only: report digests were not verified. Use the Rust CLI compare command for digest-verified comparison.";
    setSummary({
      title: "Local baseline comparison",
      complete: comparison.complete,
      itemLabel: "Compared paths",
      itemCount: changedCount + unverifiableCount + unchangedCount,
      reviewCount: changedCount,
      warningLabel: "Unverifiable paths",
      warningCount: unverifiableCount,
      source: `Compared local files: ${baselineFile.name} → ${currentFile.name}.`,
      digest: "No digest is produced by this browser comparison.",
    });
    renderComparisonGroups(groups, unchangedCount);
    renderWarnings(notes);
    setStatus(
      reportStatus,
      "Local comparison complete. Missing paths in incomplete scans are unverifiable.",
      "success",
    );
  } catch (error) {
    setStatus(reportStatus, error instanceof Error ? error.message : "The reports could not be compared.", "error");
  }
}

function browserStorage() {
  try {
    return window.localStorage;
  } catch {
    throw new Error("Browser localStorage is unavailable; the simulator ledger cannot be accessed.");
  }
}

function readLabEvents() {
  const source = browserStorage().getItem(LAB_STORAGE_KEY);
  if (source === null) return [];

  let events;
  try {
    events = JSON.parse(source);
  } catch {
    throw new Error("The browser-local simulation ledger contains invalid JSON.");
  }
  const valid = Array.isArray(events) && events.every((event) =>
    isRecord(event)
    && event.simulated === true
    && typeof event.event_id === "string"
    && Number.isSafeInteger(event.sequence)
    && event.sequence > 0
    && Object.hasOwn(SCENARIOS, event.scenario_id)
    && typeof event.recorded_at === "string"
    && typeof event.event_summary === "string");
  if (!valid) throw new Error("The browser-local simulation ledger has an invalid format.");
  return events.slice(-MAX_LAB_EVENTS);
}

function renderLabEvents() {
  const list = byId("lab-events");
  list.replaceChildren();
  try {
    const events = readLabEvents();
    for (const event of events.slice().reverse()) {
      appendEntry(
        list,
        "SIMULATED",
        `${SCENARIOS[event.scenario_id].title} · ${event.event_id}`,
        `${event.recorded_at} · ${event.event_summary} · Browser localStorage only.`,
      );
    }
    if (events.length === 0) appendEntry(list, "INFO", "No browser-local simulation events recorded.");
    setStatus(labStatus, `${events.length} synthetic event${events.length === 1 ? "" : "s"} in this browser.`, "");
  } catch (error) {
    appendEntry(
      list,
      "LOCAL STORAGE",
      "Simulation ledger unavailable.",
      error instanceof Error ? error.message : "The ledger could not be read.",
    );
    setStatus(labStatus, error instanceof Error ? error.message : "The ledger could not be read.", "error");
  }
}

function previewSimulation() {
  const scenario = SCENARIOS[byId("preview-scenario").value];
  const result = byId("preview-result");
  result.replaceChildren();
  if (!scenario) {
    setStatus(labStatus, "Choose one of the listed synthetic scenarios.", "error");
    return;
  }

  const heading = document.createElement("div");
  heading.className = "finding-heading";
  const badge = document.createElement("span");
  badge.className = "badge";
  badge.textContent = "SIMULATION ONLY";
  const title = document.createElement("strong");
  title.textContent = scenario.title;
  heading.append(badge, title);
  const summary = document.createElement("p");
  summary.textContent = scenario.summary;
  const responseTitle = document.createElement("strong");
  responseTitle.textContent = "Safe response preview";
  const responseList = document.createElement("ul");
  for (const response of scenario.response) {
    const item = document.createElement("li");
    item.textContent = response;
    responseList.append(item);
  }
  result.append(heading, summary, responseTitle, responseList);
  result.hidden = false;
}

function recordSimulation() {
  const scenarioId = byId("event-scenario").value;
  const scenario = SCENARIOS[scenarioId];
  if (!scenario) {
    setStatus(labStatus, "Choose one of the listed synthetic scenarios.", "error");
    return;
  }
  try {
    const events = readLabEvents();
    const sequence = events.reduce((highest, event) => Math.max(highest, event.sequence), 0) + 1;
    const event = {
      simulated: true,
      event_id: `SIM-${String(sequence).padStart(3, "0")}`,
      sequence,
      scenario_id: scenarioId,
      recorded_at: new Date().toISOString(),
      event_summary: scenario.summary,
    };
    const updated = [...events, event].slice(-MAX_LAB_EVENTS);
    browserStorage().setItem(LAB_STORAGE_KEY, JSON.stringify(updated));
    renderLabEvents();
    setStatus(labStatus, `Recorded ${event.event_id} in this browser only; no action was executed.`, "success");
  } catch (error) {
    setStatus(labStatus, error instanceof Error ? error.message : "The simulated event could not be recorded.", "error");
  }
}

function clearSimulationLedger() {
  try {
    browserStorage().removeItem(LAB_STORAGE_KEY);
    renderLabEvents();
    setStatus(labStatus, "Cleared this browser's simulated-event ledger only.", "success");
  } catch (error) {
    setStatus(labStatus, error instanceof Error ? error.message : "The local ledger could not be cleared.", "error");
  }
}

function activateTab(selected, moveFocus = false) {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  for (const tab of tabs) {
    const active = tab === selected;
    tab.setAttribute("aria-selected", String(active));
    tab.tabIndex = active ? 0 : -1;
    byId(tab.getAttribute("aria-controls")).hidden = !active;
  }
  if (moveFocus) selected.focus();
}

function installTabNavigation() {
  const tabs = [...document.querySelectorAll('[role="tab"]')];
  const tablist = document.querySelector('[role="tablist"]');
  for (const tab of tabs) {
    tab.addEventListener("click", () => activateTab(tab));
  }
  tablist.addEventListener("keydown", (event) => {
    const currentIndex = tabs.indexOf(document.activeElement);
    let nextIndex = currentIndex;
    if (event.key === "ArrowRight") nextIndex = (currentIndex + 1) % tabs.length;
    else if (event.key === "ArrowLeft") nextIndex = (currentIndex - 1 + tabs.length) % tabs.length;
    else if (event.key === "Home") nextIndex = 0;
    else if (event.key === "End") nextIndex = tabs.length - 1;
    else return;
    event.preventDefault();
    activateTab(tabs[nextIndex], true);
  });
}

byId("load-report").addEventListener("click", loadSelectedReport);
byId("compare-reports").addEventListener("click", compareSelectedReports);
byId("preview-response").addEventListener("click", previewSimulation);
byId("record-event").addEventListener("click", recordSimulation);
byId("clear-events").addEventListener("click", clearSimulationLedger);
installTabNavigation();
renderLabEvents();
