"use strict";

const MAX_REPORT_BYTES = 16 * 1024 * 1024;
const fileInput = document.getElementById("report-file");
const statusMessage = document.getElementById("status");
const reportPanel = document.getElementById("report");

function setStatus(message, kind) {
  statusMessage.textContent = message;
  statusMessage.dataset.kind = kind;
}

function setText(id, value) {
  document.getElementById(id).textContent = String(value);
}

function appendListItem(list, label, detail) {
  const item = document.createElement("li");
  item.className = "finding";
  const heading = document.createElement("div");
  heading.className = "finding-heading";
  const badge = document.createElement("span");
  badge.className = "badge";
  badge.textContent = label;
  const title = document.createElement("strong");
  title.textContent = detail;
  heading.append(badge, title);
  item.append(heading);
  list.append(item);
}

function showFindings(findings) {
  const list = document.getElementById("findings");
  list.replaceChildren();
  for (const finding of findings) {
    const item = document.createElement("li");
    item.className = "finding";
    const heading = document.createElement("div");
    heading.className = "finding-heading";
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = String(finding.severity || "review").toUpperCase();
    const title = document.createElement("strong");
    title.textContent = String(finding.title || finding.rule_id || "Review signal");
    heading.append(badge, title);
    const evidence = document.createElement("code");
    evidence.className = "finding-path";
    const evidenceText = Array.isArray(finding.evidence)
      ? finding.evidence.join(", ")
      : finding.relative_path || "Evidence unavailable";
    evidence.textContent = String(evidenceText);
    const rationale = document.createElement("p");
    rationale.textContent = String(finding.rationale || "No additional explanation.");
    item.append(heading, evidence, rationale);
    list.append(item);
  }
  if (findings.length === 0) {
    appendListItem(list, "INFO", "No heuristic review signals were recorded.");
  }
}

function showWarnings(warnings) {
  const list = document.getElementById("warnings");
  list.replaceChildren();
  for (const warning of warnings) {
    if (typeof warning === "string") {
      appendListItem(list, "WARNING", warning);
      continue;
    }
    const code = typeof warning.code === "string" ? warning.code : "collection_warning";
    const path = typeof warning.relative_path === "string" ? ` · ${warning.relative_path}` : "";
    appendListItem(list, "WARNING", `${code}${path}`);
  }
  if (warnings.length === 0) {
    appendListItem(list, "INFO", "No collection warnings were recorded.");
  }
}

function validateReport(report) {
  if (!report || report.schema_version !== "1.0" || report.tool !== "iws-cyber-security") {
    throw new Error("Unsupported report schema or tool identity.");
  }
  const directoryReport = report.scope === "operator_selected_local_directory";
  const snapshotReport = report.scope === "operator_supplied_local_host_snapshot";
  if (
    (!directoryReport && !snapshotReport) ||
    (directoryReport && !Array.isArray(report.artifacts)) ||
    !Array.isArray(report.findings) ||
    !report.inventory ||
    !Array.isArray(report.inventory.warnings) ||
    typeof report.digest_sha256 !== "string"
  ) {
    throw new Error("Report is missing required local-audit fields.");
  }
  if (snapshotReport && (!report.host || typeof report.snapshot_sha256 !== "string")) {
    throw new Error("Snapshot report is missing host or input-digest fields.");
  }
}

async function loadReport(file) {
  if (file.size > MAX_REPORT_BYTES) {
    throw new Error(`Report exceeds the ${MAX_REPORT_BYTES}-byte viewer limit.`);
  }
  const report = JSON.parse(await file.text());
  validateReport(report);
  reportPanel.hidden = false;
  const snapshotReport = report.scope === "operator_supplied_local_host_snapshot";
  const inventoryCount = snapshotReport
    ? (report.inventory.process_records ?? 0)
      + (report.inventory.persistence_entries ?? 0)
      + (report.inventory.firewall_profiles ?? 0)
    : report.inventory.files_seen ?? 0;
  document.getElementById("items-label").textContent = snapshotReport ? "Evidence records" : "Files inventoried";
  document.getElementById("hashes-label").textContent = snapshotReport ? "Snapshot hash" : "Files hashed";
  setText("complete", report.complete ? "Complete" : "Partial");
  setText("files-seen", inventoryCount);
  setText("files-hashed", snapshotReport ? "Recorded" : report.inventory.files_hashed ?? 0);
  setText("finding-count", report.findings.length);
  setText("warning-count", report.inventory.warnings.length);
  setText("captured", report.captured_at_unix_ms ?? "Unavailable");
  setText("digest", report.digest_sha256);
  document.getElementById("snapshot-host-row").hidden = !snapshotReport;
  document.getElementById("snapshot-digest-row").hidden = !snapshotReport;
  if (snapshotReport) {
    setText("snapshot-host", `${report.host.os} (${report.host.architecture})`);
    setText("snapshot-digest", report.snapshot_sha256);
  }
  showFindings(report.findings);
  showWarnings(report.inventory.warnings);
  setStatus(`Loaded ${file.name}. Report data is displayed as text only.`, "success");
}

fileInput.addEventListener("change", async () => {
  reportPanel.hidden = true;
  const file = fileInput.files && fileInput.files[0];
  if (!file) {
    setStatus("Select an audit report generated by the Rust tool.", "");
    return;
  }
  try {
    await loadReport(file);
  } catch (error) {
    setStatus(error instanceof Error ? error.message : "The report could not be read.", "error");
  }
});
