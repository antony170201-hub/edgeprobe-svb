const PRESETS = {
  openmeteo: {
    tab: "probe",
    url: "https://api.open-meteo.com/v1/forecast?latitude=40.71&longitude=-74.01&current_weather=true",
    runs: 4,
  },
  github: {
    tab: "probe",
    url: "https://api.github.com/repos/cloudflare/workers-sdk",
    runs: 3,
  },
  wiki: {
    tab: "probe",
    url: "https://en.wikipedia.org/api/rest_v1/page/summary/Cloudflare",
    runs: 3,
  },
  "diff-weather": {
    tab: "diff",
    urlA: "https://api.open-meteo.com/v1/forecast?latitude=40.71&longitude=-74.01&current_weather=true",
    urlB: "https://api.open-meteo.com/v1/forecast?latitude=35.68&longitude=139.69&current_weather=true",
  },
};

function esc(s) {
  return String(s ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function fmtBytes(b) {
  if (!b && b !== 0) return "—";
  if (b < 1024) return `${b} B`;
  if (b < 1024 * 1024) return `${(b / 1024).toFixed(1)} KB`;
  return `${(b / (1024 * 1024)).toFixed(2)} MB`;
}

function fmtVal(v) {
  if (v === undefined) return "—";
  if (typeof v === "string") return `"${v.length > 60 ? v.slice(0, 60) + "…" : v}"`;
  const s = JSON.stringify(v);
  return s.length > 70 ? s.slice(0, 70) + "…" : s;
}

function switchTab(name) {
  document.querySelectorAll(".tab").forEach((b) => {
    const active = b.dataset.tab === name;
    b.classList.toggle("active", active);
    b.setAttribute("aria-selected", String(active));
  });
  document.querySelectorAll(".panel").forEach((p) => {
    p.classList.toggle("active", p.id === `tab-${name}`);
  });
}

function renderLatencyChart(runs, medianMs) {
  const box = document.getElementById("latency-chart");
  if (!runs || runs.length === 0) {
    box.innerHTML = `<div class="kpi-sub">No timing data yet.</div>`;
    return;
  }
  const W = 540, H = 220, padL = 52, padR = 24, padT = 26, padB = 34;
  const maxVal = Math.max(20, ...runs.map((r) => r.latency_ms)) * 1.18;
  const innerW = W - padL - padR;
  const innerH = H - padT - padB;
  const slot = innerW / runs.length;
  const barW = Math.min(58, slot * 0.62);

  let grid = "";
  for (let i = 0; i <= 4; i++) {
    const v = (maxVal / 4) * i;
    const y = padT + innerH - (v / maxVal) * innerH;
    grid += `<line x1="${padL}" y1="${y.toFixed(1)}" x2="${W - padR}" y2="${y.toFixed(1)}" stroke="#1e2d47" stroke-width="1"/>`;
    grid += `<text x="${padL - 8}" y="${(y + 4).toFixed(1)}" fill="#64748b" font-size="10.5" font-family="ui-monospace,monospace" text-anchor="end">${Math.round(v)}ms</text>`;
  }

  let bars = "";
  runs.forEach((r, idx) => {
    const bh = Math.max(3, (r.latency_ms / maxVal) * innerH);
    const x = padL + idx * slot + (slot - barW) / 2;
    const y = padT + innerH - bh;
    const fill = !r.ok ? "#f43f5e" : idx === 0 ? "#38bdf8" : "#10b981";
    const lbl = idx === 0 ? "Run 1 (Cold)" : `Run ${r.run} (Warm)`;
    bars += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${bh.toFixed(1)}" rx="6" fill="${fill}" opacity="0.92"/>`;
    bars += `<text x="${(x + barW / 2).toFixed(1)}" y="${(y - 7).toFixed(1)}" fill="#f8fafc" font-size="11.5" font-weight="700" font-family="ui-monospace,monospace" text-anchor="middle">${r.latency_ms}ms</text>`;
    bars += `<text x="${(x + barW / 2).toFixed(1)}" y="${H - 12}" fill="#94a3b8" font-size="10.5" text-anchor="middle">${lbl}</text>`;
  });

  const medY = padT + innerH - (medianMs / maxVal) * innerH;
  const medLine = `<line x1="${padL}" y1="${medY.toFixed(1)}" x2="${W - padR}" y2="${medY.toFixed(1)}" stroke="#f59e0b" stroke-width="1.5" stroke-dasharray="5,4"/>
    <text x="${W - padR}" y="${(medY - 5).toFixed(1)}" fill="#fcd34d" font-size="10" font-family="ui-monospace,monospace" text-anchor="end">median ${medianMs}ms</text>`;

  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" width="100%" height="${H}" role="img" aria-label="Latency waterfall chart">${grid}${bars}${medLine}</svg>`;
}

function renderProbe(data) {
  document.getElementById("kpi-median").textContent = `${data.stats.median_ms} ms`;
  const delta = data.stats.cold_vs_warm_delta_ms;
  document.getElementById("kpi-delta").textContent =
    data.runs.length > 1
      ? delta >= 0
        ? `Cold start +${delta} ms vs. warm`
        : `Run 1 ${Math.abs(delta)} ms faster than warm`
      : "Single run";

  document.getElementById("kpi-p95").textContent = `${data.stats.p95_ms} ms`;
  document.getElementById("kpi-range").textContent = `Min ${data.stats.min_ms} ms · Max ${data.stats.max_ms} ms`;

  document.getElementById("kpi-status").textContent = `HTTP ${data.status || "ERR"}`;
  document.getElementById("kpi-size").textContent = `${fmtBytes(data.bytes)} · ${data.content_type.split(";")[0]}`;

  const gradeEl = document.getElementById("kpi-grade");
  gradeEl.textContent = data.security.grade;
  gradeEl.classList.remove("grade-warn", "grade-bad");
  if (["C", "D"].includes(data.security.grade)) gradeEl.classList.add("grade-warn");
  if (data.security.grade === "F") gradeEl.classList.add("grade-bad");

  document.getElementById("kpi-score").textContent = `${data.security.score} / 100 pts`;
  document.getElementById("kpi-colo").textContent = `Edge PoP: ${data.edge_colo}`;
  document.getElementById("waterfall-tag").textContent = `${data.runs.length} runs`;

  renderLatencyChart(data.runs, data.stats.median_ms);

  const hdrBox = document.getElementById("headers-list");
  hdrBox.innerHTML = data.security.checks
    .map(
      (c) => `<div class="hdr-row" title="${esc(c.note)}">
        <div class="hdr-name">${esc(c.label)}</div>
        <span class="pill ${c.status}">${c.status}</span>
        <div class="hdr-val">${esc(c.value)}</div>
      </div>`
    )
    .join("");

  document.getElementById("payload-type").textContent = data.is_json ? "JSON" : "TEXT";
  document.getElementById("payload-meta").textContent = data.truncated
    ? `Preview truncated at 12 KB (full response ${fmtBytes(data.bytes)}).`
    : `Full response (${fmtBytes(data.bytes)}).`;
  document.getElementById("payload-preview").textContent = data.is_json
    ? JSON.stringify(data.json_preview, null, 2).slice(0, 12000)
    : data.raw_preview;

  document.getElementById("snippet-curl").textContent = data.snippets.curl;
  document.getElementById("snippet-fetch").textContent = data.snippets.fetch;
}

async function runLiveProbe() {
  const url = document.getElementById("probe-url").value.trim();
  const runs = Number(document.getElementById("probe-runs").value || 4);
  const errEl = document.getElementById("probe-error");
  const loadEl = document.getElementById("probe-loading");
  const btn = document.getElementById("probe-btn");

  errEl.classList.add("hidden");
  loadEl.classList.remove("hidden");
  btn.disabled = true;

  try {
    const resp = await fetch("/api/probe", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ url, runs }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);
    renderProbe(data);
  } catch (err) {
    errEl.textContent = String(err.message || err);
    errEl.classList.remove("hidden");
  } finally {
    loadEl.classList.add("hidden");
    btn.disabled = false;
  }
}

async function runLiveDiff() {
  const urlA = document.getElementById("diff-url-a").value.trim();
  const urlB = document.getElementById("diff-url-b").value.trim();
  const errEl = document.getElementById("diff-error");
  const loadEl = document.getElementById("diff-loading");
  const btn = document.getElementById("diff-btn");

  errEl.classList.add("hidden");
  loadEl.classList.remove("hidden");
  btn.disabled = true;

  try {
    const resp = await fetch("/api/diff", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ urlA, urlB }),
    });
    const data = await resp.json();
    if (!resp.ok) throw new Error(data.error || `HTTP ${resp.status}`);

    document.getElementById("diff-lat-a").textContent = `${data.left.median_ms} ms`;
    document.getElementById("diff-sec-a").textContent = `HTTP ${data.left.status} · Grade ${data.left.security_grade} (${data.left.security_score})`;
    document.getElementById("diff-lat-b").textContent = `${data.right.median_ms} ms`;
    document.getElementById("diff-sec-b").textContent = `HTTP ${data.right.status} · Grade ${data.right.security_grade} (${data.right.security_score})`;
    const dBytes = data.payload_delta_bytes;
    document.getElementById("diff-bytes").textContent = `${dBytes >= 0 ? "+" : ""}${dBytes} B`;
    document.getElementById("diff-winner").textContent =
      `Faster: Endpoint ${data.latency_winner === "left" ? "A" : "B"} · Security: ${
        data.security_winner === "tie" ? "Tie" : data.security_winner === "left" ? "A" : "B"
      }`;
    document.getElementById("diff-count").textContent = `${data.diff_count}`;

    const tbody = document.getElementById("diff-tbody");
    if (!data.diffs || data.diffs.length === 0) {
      tbody.innerHTML = `<tr><td colspan="4" class="empty-row">Responses are structurally identical.</td></tr>`;
    } else {
      tbody.innerHTML = data.diffs
        .map((d) => {
          const pillCls = d.kind === "type_changed" ? "type" : d.kind;
          const lbl = d.kind === "type_changed" ? "type" : d.kind;
          return `<tr>
            <td>${esc(d.path)}</td>
            <td><span class="pill ${pillCls}">${lbl}</span></td>
            <td class="val-left">${esc(fmtVal(d.left))}</td>
            <td class="val-right">${esc(fmtVal(d.right))}</td>
          </tr>`;
        })
        .join("");
    }
  } catch (err) {
    errEl.textContent = String(err.message || err);
    errEl.classList.remove("hidden");
  } finally {
    loadEl.classList.add("hidden");
    btn.disabled = false;
  }
}

document.querySelectorAll(".tab").forEach((btn) => {
  btn.addEventListener("click", () => switchTab(btn.dataset.tab));
});

document.querySelectorAll(".preset-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    const p = PRESETS[btn.dataset.preset];
    if (!p) return;
    if (p.tab === "diff") {
      document.getElementById("diff-url-a").value = p.urlA;
      document.getElementById("diff-url-b").value = p.urlB;
      switchTab("diff");
      runLiveDiff();
    } else {
      document.getElementById("probe-url").value = p.url;
      document.getElementById("probe-runs").value = String(p.runs);
      switchTab("probe");
      runLiveProbe();
    }
  });
});

document.getElementById("probe-form").addEventListener("submit", (e) => {
  e.preventDefault();
  runLiveProbe();
});

document.getElementById("diff-form").addEventListener("submit", (e) => {
  e.preventDefault();
  runLiveDiff();
});

document.querySelectorAll(".copy-btn").forEach((btn) => {
  btn.addEventListener("click", async () => {
    const target = document.getElementById(btn.dataset.copy);
    if (!target) return;
    try {
      await navigator.clipboard.writeText(target.textContent || "");
      const old = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => (btn.textContent = old), 1200);
    } catch {
      btn.textContent = "Failed";
    }
  });
});

// Auto-run initial live probe on load
runLiveProbe();
