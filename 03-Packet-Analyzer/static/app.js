"use strict";

const state = {
  analysis: null,
  activeSampleId: null,
};

const els = {
  exportMdBtn: document.getElementById("exportMdBtn"),
  exportJsonBtn: document.getElementById("exportJsonBtn"),
  dropZone: document.getElementById("dropZone"),
  fileInput: document.getElementById("fileInput"),
  sampleList: document.getElementById("sampleList"),
  errorBanner: document.getElementById("errorBanner"),
  resultsContainer: document.getElementById("resultsContainer"),
  verdictCard: document.getElementById("verdictCard"),
  gaugeProgress: document.getElementById("gaugeProgress"),
  riskScoreValue: document.getElementById("riskScoreValue"),
  verdictBadge: document.getElementById("verdictBadge"),
  fileNameTag: document.getElementById("fileNameTag"),
  verdictLabel: document.getElementById("verdictLabel"),
  verdictAction: document.getElementById("verdictAction"),
  mitreRow: document.getElementById("mitreRow"),
  kpiPackets: document.getElementById("kpiPackets"),
  kpiBytes: document.getElementById("kpiBytes"),
  kpiHosts: document.getElementById("kpiHosts"),
  kpiDuration: document.getElementById("kpiDuration"),
  protoRow: document.getElementById("protoRow"),
  tabCountFindings: document.getElementById("tabCountFindings"),
  tabCountPackets: document.getElementById("tabCountPackets"),
  tabCountConvs: document.getElementById("tabCountConvs"),
  findingsList: document.getElementById("findingsList"),
  recsList: document.getElementById("recsList"),
  packetFilter: document.getElementById("packetFilter"),
  protoFilter: document.getElementById("protoFilter"),
  packetTableBody: document.getElementById("packetTableBody"),
  hexTitle: document.getElementById("hexTitle"),
  hexDump: document.getElementById("hexDump"),
  convsTableWrap: document.getElementById("convsTableWrap"),
  talkersWrap: document.getElementById("talkersWrap"),
  dnsWrap: document.getElementById("dnsWrap"),
};

function createEl(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined && text !== null) el.textContent = String(text);
  return el;
}

function showError(msg) {
  els.errorBanner.textContent = msg;
  els.errorBanner.classList.remove("hidden");
}

function clearError() {
  els.errorBanner.textContent = "";
  els.errorBanner.classList.add("hidden");
}

function gaugeColor(level) {
  if (level === "critical") return "#ef4444";
  if (level === "high") return "#f97316";
  if (level === "medium") return "#f59e0b";
  return "#10b981";
}

function formatBytes(n) {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MB`;
}

function renderAnalysis(data) {
  clearError();
  state.analysis = data;
  els.resultsContainer.classList.remove("hidden");
  els.exportMdBtn.disabled = false;
  els.exportJsonBtn.disabled = false;

  const level = data.verdict.level;
  const score = data.risk_score;
  els.verdictCard.className = `verdict-card level-${level}`;
  els.riskScoreValue.textContent = String(score);
  const circ = 2 * Math.PI * 50;
  els.gaugeProgress.style.strokeDashoffset = String(circ * (1 - score / 100));
  els.gaugeProgress.style.stroke = gaugeColor(level);

  els.verdictBadge.className = `badge sev-${level}`;
  els.verdictBadge.textContent = level.toUpperCase();
  els.fileNameTag.textContent = `${data.file.filename} (v${data.file.pcap_version})`;
  els.verdictLabel.textContent = data.verdict.label;
  els.verdictAction.textContent = data.verdict.action;

  els.mitreRow.replaceChildren();
  (data.mitre_techniques || []).forEach((t) => {
    els.mitreRow.appendChild(createEl("span", "mitre-chip", `MITRE ${t}`));
  });

  const s = data.summary;
  els.kpiPackets.textContent = s.total_packets.toLocaleString();
  els.kpiBytes.textContent = formatBytes(s.total_bytes);
  els.kpiHosts.textContent = `${s.unique_src_ips} / ${s.unique_dst_ips}`;
  els.kpiDuration.textContent = `${data.file.duration_seconds}s`;

  els.protoRow.replaceChildren();
  els.protoFilter.replaceChildren(createEl("option", "", "All Protocols"));
  els.protoFilter.firstChild.value = "";
  Object.entries(s.protocol_distribution).forEach(([proto, count]) => {
    const pill = createEl("span", "proto-pill");
    pill.appendChild(createEl("strong", "", proto));
    pill.appendChild(document.createTextNode(`${count}`));
    els.protoRow.appendChild(pill);

    const opt = createEl("option", "", `${proto} (${count})`);
    opt.value = proto;
    els.protoFilter.appendChild(opt);
  });

  els.tabCountFindings.textContent = String(data.findings.length);
  els.tabCountPackets.textContent = String(data.packets.length);
  els.tabCountConvs.textContent = String(s.conversations.length);

  renderFindings(data.findings, data.recommendations);
  renderPackets();
  renderConversations(s);
}

function renderFindings(findings, recs) {
  els.findingsList.replaceChildren();
  if (!findings.length) {
    const box = createEl("div", "panel");
    box.appendChild(createEl("p", "", "No suspicious traffic anomalies fired for this PCAP capture."));
    els.findingsList.appendChild(box);
  } else {
    findings.forEach((f) => {
      const card = createEl("article", `finding-card sev-border-${f.severity}`);
      const top = createEl("div", "finding-top");
      const meta = createEl("div", "finding-meta");
      meta.appendChild(createEl("span", `badge sev-${f.severity}`, f.severity));
      meta.appendChild(createEl("span", "mono-pill", f.rule_id));
      meta.appendChild(createEl("span", "mono-pill", f.category));
      if (f.mitre_attack) meta.appendChild(createEl("span", "mitre-chip", f.mitre_attack));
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

  els.recsList.replaceChildren();
  (recs || []).forEach((r) => els.recsList.appendChild(createEl("li", "", r)));
}

function renderPackets() {
  if (!state.analysis) return;
  const query = els.packetFilter.value.trim().toLowerCase();
  const proto = els.protoFilter.value;
  els.packetTableBody.replaceChildren();

  const filtered = state.analysis.packets.filter((p) => {
    if (proto && p.protocol !== proto) return false;
    if (!query) return true;
    const hay = `${p.src_ip}:${p.src_port || ""} ${p.dst_ip}:${p.dst_port || ""} ${p.protocol} ${p.info}`.toLowerCase();
    return hay.includes(query);
  });

  filtered.forEach((p) => {
    const tr = createEl("tr", "pkt-row");
    const src = p.src_port !== null ? `${p.src_ip}:${p.src_port}` : p.src_ip || p.src_mac || "—";
    const dst = p.dst_port !== null ? `${p.dst_ip}:${p.dst_port}` : p.dst_ip || p.dst_mac || "—";
    tr.appendChild(createEl("td", "mono", p.index));
    tr.appendChild(createEl("td", "mono", p.timestamp_utc.slice(11, 23)));
    tr.appendChild(createEl("td", "mono", src));
    tr.appendChild(createEl("td", "mono", dst));
    tr.appendChild(createEl("td", "mono", p.protocol));
    tr.appendChild(createEl("td", "mono", p.captured_len));
    tr.appendChild(createEl("td", "mono", p.info));
    tr.addEventListener("click", () => {
      document.querySelectorAll("tr.pkt-row.selected").forEach((r) => r.classList.remove("selected"));
      tr.classList.add("selected");
      els.hexTitle.textContent = `Packet #${p.index} — ${p.protocol} (${src} -> ${dst})`;
      const detail = [
        `Timestamp : ${p.timestamp_utc}`,
        `Ethernet  : ${p.src_mac || "—"} -> ${p.dst_mac || "—"}`,
        `TTL / Len : TTL=${p.ttl ?? "—"} | Captured=${p.captured_len} B | Payload=${p.payload_size} B`,
        `Info      : ${p.info}`,
        "",
        "--- Hex & ASCII Frame Preview ---",
        p.hex_preview,
      ];
      if (p.payload_preview) {
        detail.push("", "--- Decoded Payload Snippet ---", p.payload_preview);
      }
      els.hexDump.textContent = detail.join("\n");
    });
    els.packetTableBody.appendChild(tr);
  });
}

function buildSimpleTable(headers, rows) {
  if (!rows.length) return createEl("p", "panel-desc", "None observed.");
  const table = createEl("table");
  const thead = createEl("thead");
  const trh = createEl("tr");
  headers.forEach((h) => trh.appendChild(createEl("th", "", h)));
  thead.appendChild(trh);
  table.appendChild(thead);

  const tbody = createEl("tbody");
  rows.forEach((cols) => {
    const tr = createEl("tr");
    cols.forEach((c) => tr.appendChild(createEl("td", "mono", c)));
    tbody.appendChild(tr);
  });
  table.appendChild(tbody);
  return table;
}

function renderConversations(summary) {
  els.convsTableWrap.replaceChildren(
    buildSimpleTable(
      ["Source IP", "Destination IP", "Protocol", "Packets", "Bytes"],
      summary.conversations.map((c) => [c.src_ip, c.dst_ip, c.protocol, c.packets, formatBytes(c.bytes)])
    )
  );
  els.talkersWrap.replaceChildren(
    buildSimpleTable(
      ["Source IP", "Packets"],
      summary.top_talkers.map((t) => [t.ip, t.packets])
    )
  );
  els.dnsWrap.replaceChildren(
    buildSimpleTable(
      ["Queried Domain", "Count"],
      summary.top_dns_queries.map((d) => [d.domain, d.count])
    )
  );
}

async function loadSample(sampleId) {
  clearError();
  state.activeSampleId = sampleId;
  document.querySelectorAll(".sample-card").forEach((c) => {
    c.classList.toggle("active", c.dataset.sampleId === sampleId);
  });
  try {
    const res = await fetch(`/api/samples/${encodeURIComponent(sampleId)}`);
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Failed to analyze sample.");
    renderAnalysis(data);
  } catch (err) {
    showError(err.message);
  }
}

async function uploadPcap(file) {
  clearError();
  state.activeSampleId = null;
  document.querySelectorAll(".sample-card").forEach((c) => c.classList.remove("active"));
  const form = new FormData();
  form.append("file", file);
  try {
    const res = await fetch("/api/analyze/upload", { method: "POST", body: form });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || "Failed to parse PCAP.");
    renderAnalysis(data);
  } catch (err) {
    showError(err.message);
  }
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

async function initSamples() {
  try {
    const res = await fetch("/api/samples");
    const samples = await res.json();
    els.sampleList.replaceChildren();
    samples.forEach((s) => {
      const btn = createEl("button", "sample-card");
      btn.type = "button";
      btn.dataset.sampleId = s.id;
      const head = createEl("div", "sample-card-head");
      head.appendChild(createEl("span", "sample-title", s.title));
      head.appendChild(createEl("span", "sample-tag", s.tag));
      btn.appendChild(head);
      btn.appendChild(createEl("p", "sample-desc", s.description));
      btn.addEventListener("click", () => loadSample(s.id));
      els.sampleList.appendChild(btn);
    });
    if (samples.length > 1) loadSample(samples[1].id);
    else if (samples.length === 1) loadSample(samples[0].id);
  } catch {
    els.sampleList.textContent = "Failed to load lab captures.";
  }
}

els.dropZone.addEventListener("click", () => els.fileInput.click());
els.dropZone.addEventListener("dragover", (e) => { e.preventDefault(); els.dropZone.classList.add("drag-over"); });
els.dropZone.addEventListener("dragleave", () => els.dropZone.classList.remove("drag-over"));
els.dropZone.addEventListener("drop", (e) => {
  e.preventDefault();
  els.dropZone.classList.remove("drag-over");
  if (e.dataTransfer.files[0]) uploadPcap(e.dataTransfer.files[0]);
});
els.fileInput.addEventListener("change", () => {
  if (els.fileInput.files[0]) { uploadPcap(els.fileInput.files[0]); els.fileInput.value = ""; }
});
els.packetFilter.addEventListener("input", renderPackets);
els.protoFilter.addEventListener("change", renderPackets);

els.exportMdBtn.addEventListener("click", async () => {
  if (!state.analysis) return;
  const res = await fetch("/api/report/markdown", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ analysis: state.analysis }),
  });
  const text = await res.text();
  triggerDownload(new Blob([text], { type: "text/markdown;charset=utf-8" }), "pcap_forensics_report.md");
});
els.exportJsonBtn.addEventListener("click", () => {
  if (!state.analysis) return;
  triggerDownload(new Blob([JSON.stringify(state.analysis, null, 2)], { type: "application/json" }), "pcap_forensics_report.json");
});

document.querySelectorAll(".tab").forEach((tabBtn) => {
  tabBtn.addEventListener("click", () => {
    const target = tabBtn.dataset.tab;
    document.querySelectorAll(".tab").forEach((t) => {
      const active = t.dataset.tab === target;
      t.classList.toggle("active", active);
      t.setAttribute("aria-selected", String(active));
    });
    document.querySelectorAll(".tab-panel").forEach((p) => {
      p.classList.toggle("active", p.id === `tab-${target}`);
    });
  });
});

initSamples();
