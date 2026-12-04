"use strict";

const state = {
  currentAnalysis: null,
  activeSampleId: null,
};

const els = {
  orgDomainInput: document.getElementById("orgDomainInput"),
  exportMdBtn: document.getElementById("exportMdBtn"),
  exportJsonBtn: document.getElementById("exportJsonBtn"),
  dropZone: document.getElementById("dropZone"),
  fileInput: document.getElementById("fileInput"),
  sampleList: document.getElementById("sampleList"),
  rawEmailInput: document.getElementById("rawEmailInput"),
  analyzeRawBtn: document.getElementById("analyzeRawBtn"),
  errorBanner: document.getElementById("errorBanner"),
  emptyState: document.getElementById("emptyState"),
  resultsContainer: document.getElementById("resultsContainer"),
  verdictCard: document.getElementById("verdictCard"),
  gaugeProgress: document.getElementById("gaugeProgress"),
  riskScoreValue: document.getElementById("riskScoreValue"),
  verdictBadge: document.getElementById("verdictBadge"),
  fileNameTag: document.getElementById("fileNameTag"),
  verdictLabel: document.getElementById("verdictLabel"),
  verdictAction: document.getElementById("verdictAction"),
  mitreRow: document.getElementById("mitreRow"),
  authSpf: document.getElementById("authSpf"),
  authDkim: document.getElementById("authDkim"),
  authDmarc: document.getElementById("authDmarc"),
  metaSubject: document.getElementById("metaSubject"),
  metaFrom: document.getElementById("metaFrom"),
  metaReplyTo: document.getElementById("metaReplyTo"),
  metaReturnPath: document.getElementById("metaReturnPath"),
  metaSha256: document.getElementById("metaSha256"),
  tabCountFindings: document.getElementById("tabCountFindings"),
  tabCountHops: document.getElementById("tabCountHops"),
  tabCountIocs: document.getElementById("tabCountIocs"),
  tabCountAtt: document.getElementById("tabCountAtt"),
  findingsList: document.getElementById("findingsList"),
  recommendationsList: document.getElementById("recommendationsList"),
  authEvidenceList: document.getElementById("authEvidenceList"),
  hopsList: document.getElementById("hopsList"),
  iocGrid: document.getElementById("iocGrid"),
  urlsTableWrap: document.getElementById("urlsTableWrap"),
  attachmentsWrap: document.getElementById("attachmentsWrap"),
  bodyPreview: document.getElementById("bodyPreview"),
  copyIocsBtn: document.getElementById("copyIocsBtn"),
};

function clearError() {
  els.errorBanner.textContent = "";
  els.errorBanner.classList.add("hidden");
}

function showError(message) {
  els.errorBanner.textContent = message;
  els.errorBanner.classList.remove("hidden");
}

function getOrgDomain() {
  return els.orgDomainInput.value.trim();
}

function createEl(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}

function authClass(status) {
  if (status === "pass" || status === "bestguesspass") return "auth-pass";
  if (status === "fail" || status === "permerror") return "auth-fail";
  if (status === "softfail") return "auth-softfail";
  if (status === "neutral" || status === "temperror") return "auth-neutral";
  return "auth-missing";
}

function gaugeColor(level) {
  switch (level) {
    case "critical": return "#ef4444";
    case "high": return "#f97316";
    case "medium": return "#f59e0b";
    default: return "#10b981";
  }
}

function renderAnalysis(data) {
  clearError();
  state.currentAnalysis = data;
  els.emptyState.classList.add("hidden");
  els.resultsContainer.classList.remove("hidden");
  els.exportMdBtn.disabled = false;
  els.exportJsonBtn.disabled = false;

  const level = data.verdict.level;
  const score = data.risk_score;

  // Verdict card & radial gauge
  els.verdictCard.className = `verdict-card level-${level}`;
  els.riskScoreValue.textContent = String(score);
  const circumference = 2 * Math.PI * 50;
  const offset = circumference * (1 - score / 100);
  els.gaugeProgress.style.strokeDashoffset = String(offset);
  els.gaugeProgress.style.stroke = gaugeColor(level);

  els.verdictBadge.className = `badge sev-${level}`;
  els.verdictBadge.textContent = level.toUpperCase();
  els.fileNameTag.textContent = `${data.file.filename} (${data.file.size_bytes.toLocaleString()} B)`;
  els.verdictLabel.textContent = data.verdict.label;
  els.verdictAction.textContent = data.verdict.action;

  els.mitreRow.replaceChildren();
  (data.mitre_techniques || []).forEach((tech) => {
    els.mitreRow.appendChild(createEl("span", "mitre-chip", `MITRE ${tech}`));
  });

  // Auth pills
  [
    ["spf", els.authSpf],
    ["dkim", els.authDkim],
    ["dmarc", els.authDmarc],
  ].forEach(([key, node]) => {
    const status = (data.authentication[key] && data.authentication[key].status) || "missing";
    node.className = `auth-pill ${authClass(status)}`;
    node.textContent = status.toUpperCase();
  });

  // Metadata strip
  const hdr = data.headers;
  els.metaSubject.textContent = hdr.subject || "(no subject)";
  const fromDisplay = hdr.from.display_name ? `${hdr.from.display_name} <${hdr.from.address}>` : hdr.from.address;
  els.metaFrom.textContent = fromDisplay || "(missing)";
  els.metaReplyTo.textContent = hdr.reply_to.address || "(none)";
  els.metaReturnPath.textContent = hdr.return_path.address || "(none)";
  els.metaSha256.textContent = data.file.sha256;
  els.metaSha256.title = data.file.sha256;

  // Tab counts
  els.tabCountFindings.textContent = String(data.findings.length);
  els.tabCountHops.textContent = String(data.hops.length);
  const totalIocs =
    data.iocs.urls.length +
    data.iocs.domains.length +
    data.iocs.public_ips.length +
    data.iocs.emails.length;
  els.tabCountIocs.textContent = String(totalIocs);
  els.tabCountAtt.textContent = String(data.attachments.length);

  renderFindings(data.findings, data.recommendations);
  renderHops(data.authentication, data.hops);
  renderIocs(data.iocs, data.urls);
  renderAttachmentsAndBody(data.attachments, data.body_preview);
}

function renderFindings(findings, recommendations) {
  els.findingsList.replaceChildren();
  if (!findings.length) {
    const cleanBox = createEl("div", "panel");
    cleanBox.appendChild(
      createEl("p", "", "No phishing detection rules fired for this email. Authentication and content signals appear clean.")
    );
    els.findingsList.appendChild(cleanBox);
  } else {
    findings.forEach((f) => {
      const card = createEl("article", `finding-card sev-border-${f.severity}`);
      const top = createEl("div", "finding-top");
      const meta = createEl("div", "finding-meta");

      meta.appendChild(createEl("span", `badge sev-${f.severity}`, f.severity));
      meta.appendChild(createEl("span", "mono-pill", f.rule_id));
      meta.appendChild(createEl("span", "mono-pill", f.category));
      if (f.mitre_attack) {
        meta.appendChild(createEl("span", "mitre-chip", f.mitre_attack));
      }
      top.appendChild(meta);
      top.appendChild(createEl("span", "score-pill", `+${f.score_impact} pts`));

      card.appendChild(top);
      card.appendChild(createEl("h3", "finding-title", f.title));
      card.appendChild(createEl("p", "finding-summary", f.summary));

      if (f.evidence && f.evidence.length) {
        const ul = createEl("ul", "evidence-list");
        f.evidence.forEach((ev) => ul.appendChild(createEl("li", "", ev)));
        card.appendChild(ul);
      }
      els.findingsList.appendChild(card);
    });
  }

  els.recommendationsList.replaceChildren();
  (recommendations || []).forEach((rec) => {
    els.recommendationsList.appendChild(createEl("li", "", rec));
  });
}

function renderHops(auth, hops) {
  els.authEvidenceList.replaceChildren();
  ["spf", "dkim", "dmarc"].forEach((mech) => {
    const row = createEl("div", "kv-row");
    row.appendChild(createEl("span", "", mech.toUpperCase()));
    const detail = auth[mech].evidence || `status=${auth[mech].status}`;
    row.appendChild(createEl("span", "", detail));
    els.authEvidenceList.appendChild(row);
  });

  els.hopsList.replaceChildren();
  if (!hops.length) {
    els.hopsList.appendChild(createEl("p", "panel-desc", "No Received headers present in this email."));
    return;
  }

  hops.forEach((hop) => {
    const item = createEl("div", "hop-item");
    const head = createEl("div", "hop-head");
    head.appendChild(createEl("span", "hop-num", `HOP #${hop.hop}`));
    head.appendChild(createEl("span", "mono-pill", hop.timestamp || "no timestamp"));
    item.appendChild(head);

    const route = `FROM ${hop.from_host || "(unknown)"}  ->  BY ${hop.by_host || "(unknown)"} ${hop.protocol ? `(${hop.protocol})` : ""}`;
    item.appendChild(createEl("div", "hop-detail", route));

    if (hop.ips && hop.ips.length) {
      item.appendChild(createEl("div", "hop-detail", `IPs: ${hop.ips.join(", ")}`));
    }
    els.hopsList.appendChild(item);
  });
}

function renderIocs(iocs, urls) {
  els.iocGrid.replaceChildren();
  const groups = [
    ["Defanged URLs", iocs.urls],
    ["Defanged Domains", iocs.domains],
    ["Defanged Public IPs", iocs.public_ips],
    ["Defanged Email Addresses", iocs.emails],
  ];

  groups.forEach(([label, items]) => {
    const box = createEl("div", "ioc-box");
    box.appendChild(createEl("h4", "", `${label} (${items.length})`));
    const ul = createEl("ul", "ioc-items");
    if (!items.length) {
      ul.appendChild(createEl("li", "panel-desc", "None extracted"));
    } else {
      items.forEach((val) => ul.appendChild(createEl("li", "", val)));
    }
    box.appendChild(ul);
    els.iocGrid.appendChild(box);
  });

  els.urlsTableWrap.replaceChildren();
  if (!urls.length) {
    els.urlsTableWrap.appendChild(createEl("p", "panel-desc", "No HTTP/HTTPS links detected in this email."));
    return;
  }

  const table = createEl("table");
  const thead = createEl("thead");
  const headRow = createEl("tr");
  ["Source", "Defanged Destination", "Visible Anchor Text", "Flags"].forEach((col) => {
    headRow.appendChild(createEl("th", "", col));
  });
  thead.appendChild(headRow);
  table.appendChild(thead);

  const tbody = createEl("tbody");
  urls.forEach((u) => {
    const tr = createEl("tr");
    tr.appendChild(createEl("td", "mono", u.source));
    tr.appendChild(createEl("td", "mono", u.defanged_url));
    tr.appendChild(createEl("td", "", u.anchor_text || "—"));

    const flags = [];
    if (u.is_ip_host) flags.push("RAW-IP");
    if (u.has_userinfo) flags.push("@-OBFUSCATED");
    if (u.scheme === "http") flags.push("HTTP");
    tr.appendChild(createEl("td", "mono", flags.join(", ") || "—"));
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  els.urlsTableWrap.appendChild(table);
}

function renderAttachmentsAndBody(attachments, bodyPreview) {
  els.attachmentsWrap.replaceChildren();
  if (!attachments.length) {
    els.attachmentsWrap.appendChild(createEl("p", "panel-desc", "No attachments present in this email."));
  } else {
    const table = createEl("table");
    const thead = createEl("thead");
    const trHead = createEl("tr");
    ["Filename", "MIME Type", "Size", "SHA-256"].forEach((col) => {
      trHead.appendChild(createEl("th", "", col));
    });
    thead.appendChild(trHead);
    table.appendChild(thead);

    const tbody = createEl("tbody");
    attachments.forEach((att) => {
      const tr = createEl("tr");
      tr.appendChild(createEl("td", "mono", att.filename));
      tr.appendChild(createEl("td", "mono", att.content_type));
      tr.appendChild(createEl("td", "mono", `${att.size_bytes.toLocaleString()} B`));
      tr.appendChild(createEl("td", "mono", att.sha256));
      tbody.appendChild(tr);
    });
    table.appendChild(tbody);
    els.attachmentsWrap.appendChild(table);
  }

  els.bodyPreview.textContent = bodyPreview || "(empty body)";
}

async function fetchSample(sampleId) {
  clearError();
  state.activeSampleId = sampleId;
  document.querySelectorAll(".sample-card").forEach((card) => {
    card.classList.toggle("active", card.dataset.sampleId === sampleId);
  });

  const org = getOrgDomain();
  const query = org ? `?org_domain=${encodeURIComponent(org)}` : "";
  try {
    const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}${query}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Failed to analyze sample.");
    renderAnalysis(data);
  } catch (err) {
    showError(err.message);
  }
}

async function uploadEmailFile(file) {
  clearError();
  state.activeSampleId = null;
  document.querySelectorAll(".sample-card").forEach((c) => c.classList.remove("active"));

  const form = new FormData();
  form.append("file", file);
  const org = getOrgDomain();
  if (org) form.append("org_domain", org);

  try {
    const res = await fetch("/api/analyze/upload", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Failed to parse uploaded file.");
    renderAnalysis(data);
  } catch (err) {
    showError(err.message);
  }
}

async function analyzeRawSource() {
  const raw = els.rawEmailInput.value;
  if (!raw.trim()) {
    showError("Paste raw email headers/body before clicking Analyze.");
    return;
  }
  clearError();
  state.activeSampleId = null;
  document.querySelectorAll(".sample-card").forEach((c) => c.classList.remove("active"));

  try {
    const res = await fetch("/api/analyze/raw", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        raw_email: raw,
        filename: "pasted_email.eml",
        org_domain: getOrgDomain() || null,
      }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Failed to analyze raw email.");
    renderAnalysis(data);
  } catch (err) {
    showError(err.message);
  }
}

async function downloadMarkdown() {
  if (!state.currentAnalysis) return;
  try {
    const res = await fetch("/api/report/markdown", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ analysis: state.currentAnalysis }),
    });
    if (!res.ok) throw new Error("Could not generate Markdown report.");
    const text = await res.text();
    const blob = new Blob([text], { type: "text/markdown;charset=utf-8" });
    triggerDownload(blob, `${state.currentAnalysis.file.filename.replace(/\.eml$/i, "")}_triage.md`);
  } catch (err) {
    showError(err.message);
  }
}

function downloadJson() {
  if (!state.currentAnalysis) return;
  const blob = new Blob([JSON.stringify(state.currentAnalysis, null, 2)], {
    type: "application/json;charset=utf-8",
  });
  triggerDownload(blob, `${state.currentAnalysis.file.filename.replace(/\.eml$/i, "")}_triage.json`);
}

function triggerDownload(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

async function copyDefangedIocs() {
  if (!state.currentAnalysis) return;
  const iocs = state.currentAnalysis.iocs;
  const lines = [
    `# Defanged IOCs — ${state.currentAnalysis.file.filename}`,
    `Email SHA-256: ${state.currentAnalysis.file.sha256}`,
    "",
    "URLs:",
    ...(iocs.urls.length ? iocs.urls : ["(none)"]),
    "",
    "Domains:",
    ...(iocs.domains.length ? iocs.domains : ["(none)"]),
    "",
    "Public IPs:",
    ...(iocs.public_ips.length ? iocs.public_ips : ["(none)"]),
    "",
    "Emails:",
    ...(iocs.emails.length ? iocs.emails : ["(none)"]),
  ];
  try {
    await navigator.clipboard.writeText(lines.join("\n"));
    const original = els.copyIocsBtn.textContent;
    els.copyIocsBtn.textContent = "Copied!";
    setTimeout(() => {
      els.copyIocsBtn.textContent = original;
    }, 1400);
  } catch {
    showError("Clipboard copy failed in this browser context.");
  }
}

async function initSamples() {
  try {
    const res = await fetch("/api/samples");
    const samples = await res.json();
    els.sampleList.replaceChildren();
    samples.forEach((item) => {
      const btn = createEl("button", "sample-card");
      btn.type = "button";
      btn.dataset.sampleId = item.id;

      const head = createEl("div", "sample-card-head");
      head.appendChild(createEl("span", "sample-title", item.title));
      head.appendChild(createEl("span", "sample-tag", item.tag));
      btn.appendChild(head);
      btn.appendChild(createEl("p", "sample-desc", item.description));
      btn.addEventListener("click", () => fetchSample(item.id));
      els.sampleList.appendChild(btn);
    });

    // Auto-load the credential-harvesting demo so the workbench opens with live telemetry.
    if (samples.length > 1) {
      fetchSample(samples[1].id);
    } else if (samples.length === 1) {
      fetchSample(samples[0].id);
    }
  } catch {
    els.sampleList.textContent = "Failed to load built-in samples.";
  }
}

// Event bindings
els.dropZone.addEventListener("click", () => els.fileInput.click());
els.dropZone.addEventListener("keydown", (e) => {
  if (e.key === "Enter" || e.key === " ") {
    e.preventDefault();
    els.fileInput.click();
  }
});
els.dropZone.addEventListener("dragover", (e) => {
  e.preventDefault();
  els.dropZone.classList.add("drag-over");
});
els.dropZone.addEventListener("dragleave", () => els.dropZone.classList.remove("drag-over"));
els.dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  els.dropZone.classList.remove("drag-over");
  if (e.dataTransfer.files && e.dataTransfer.files[0]) {
    uploadEmailFile(e.dataTransfer.files[0]);
  }
});
els.fileInput.addEventListener("change", () => {
  if (els.fileInput.files && els.fileInput.files[0]) {
    uploadEmailFile(els.fileInput.files[0]);
    els.fileInput.value = "";
  }
});

els.analyzeRawBtn.addEventListener("click", analyzeRawSource);
els.exportMdBtn.addEventListener("click", downloadMarkdown);
els.exportJsonBtn.addEventListener("click", downloadJson);
els.copyIocsBtn.addEventListener("click", copyDefangedIocs);

// Re-run active sample if Protected Org Domain changes
els.orgDomainInput.addEventListener("change", () => {
  if (state.activeSampleId) {
    fetchSample(state.activeSampleId);
  }
});

// Tabs
document.querySelectorAll(".tab").forEach((tabBtn) => {
  tabBtn.addEventListener("click", () => {
    const target = tabBtn.dataset.tab;
    document.querySelectorAll(".tab").forEach((t) => {
      const active = t.dataset.tab === target;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((panel) => {
      panel.classList.toggle("active", panel.id === `tab-${target}`);
    });
  });
});

initSamples();
