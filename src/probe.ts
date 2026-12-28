export interface HeaderCheck {
  header: string;
  label: string;
  status: "pass" | "warn" | "missing";
  value: string;
  weight: number;
  points: number;
  note: string;
}

export interface SecurityAudit {
  score: number;
  grade: "A+" | "A" | "B" | "C" | "D" | "F";
  checks: HeaderCheck[];
}

export interface ProbeRun {
  run: number;
  status: number;
  ok: boolean;
  latency_ms: number;
  bytes: number;
  error?: string;
}

export interface ProbeResult {
  url: string;
  final_url: string;
  method: string;
  runs_requested: number;
  runs: ProbeRun[];
  stats: {
    min_ms: number;
    max_ms: number;
    median_ms: number;
    p95_ms: number;
    cold_vs_warm_delta_ms: number;
  };
  status: number;
  status_text: string;
  content_type: string;
  bytes: number;
  is_json: boolean;
  json_preview: unknown;
  raw_preview: string;
  truncated: boolean;
  response_headers: Record<string, string>;
  security: SecurityAudit;
  snippets: {
    curl: string;
    fetch: string;
  };
  edge_colo: string;
  probed_at: string;
}

export interface DiffEntry {
  path: string;
  kind: "added" | "removed" | "changed" | "type_changed";
  left: unknown;
  right: unknown;
}

const PRIVATE_IP_RE =
  /^(?:127\.|10\.|0\.|169\.254\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.)/;

export function validateTargetUrl(raw: string): { ok: true; url: URL } | { ok: false; error: string } {
  const trimmed = String(raw || "").trim();
  if (!trimmed) {
    return { ok: false, error: "URL is required." };
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, error: "Invalid URL format. Include https://." };
  }
  if (parsed.protocol !== "https:") {
    return { ok: false, error: "Only public https:// URLs are allowed (SSRF guard)." };
  }
  const host = parsed.hostname.toLowerCase();
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal") ||
    host === "::1" ||
    host === "[::1]" ||
    host.startsWith("[fc") ||
    host.startsWith("[fd") ||
    host.startsWith("[fe80") ||
    PRIVATE_IP_RE.test(host) ||
    /^\d{1,3}(?:\.\d{1,3}){3}$/.test(host) && (host === "0.0.0.0" || PRIVATE_IP_RE.test(host))
  ) {
    return { ok: false, error: `Blocked private or internal host: ${host}` };
  }
  if (!host.includes(".")) {
    return { ok: false, error: "Target must be a public domain name." };
  }
  return { ok: true, url: parsed };
}

export function computePercentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil((p / 100) * sorted.length) - 1));
  return Math.round(sorted[idx] * 10) / 10;
}

export function auditSecurityHeaders(headers: Record<string, string>): SecurityAudit {
  const get = (k: string): string => {
    const lower = k.toLowerCase();
    for (const [hk, hv] of Object.entries(headers)) {
      if (hk.toLowerCase() === lower) return hv;
    }
    return "";
  };

  const checks: HeaderCheck[] = [];

  const hsts = get("strict-transport-security");
  checks.push({
    header: "strict-transport-security",
    label: "HSTS",
    status: hsts ? (hsts.includes("max-age=") ? "pass" : "warn") : "missing",
    value: hsts || "—",
    weight: 20,
    points: hsts ? (hsts.includes("max-age=") ? 20 : 10) : 0,
    note: hsts ? "Enforces HTTPS downgrades protection." : "Add max-age=31536000; includeSubDomains.",
  });

  const csp = get("content-security-policy");
  checks.push({
    header: "content-security-policy",
    label: "CSP",
    status: csp ? (csp.includes("unsafe-inline") ? "warn" : "pass") : "missing",
    value: csp ? csp.slice(0, 80) : "—",
    weight: 20,
    points: csp ? (csp.includes("unsafe-inline") ? 12 : 20) : 0,
    note: csp ? "Restricts script & resource origins." : "Define default-src to mitigate XSS.",
  });

  const xcto = get("x-content-type-options");
  checks.push({
    header: "x-content-type-options",
    label: "X-Content-Type-Options",
    status: xcto.toLowerCase() === "nosniff" ? "pass" : xcto ? "warn" : "missing",
    value: xcto || "—",
    weight: 15,
    points: xcto.toLowerCase() === "nosniff" ? 15 : xcto ? 7 : 0,
    note: xcto ? "Prevents MIME-type sniffing." : "Set value to nosniff.",
  });

  const xfo = get("x-frame-options");
  checks.push({
    header: "x-frame-options",
    label: "X-Frame-Options",
    status: xfo ? "pass" : csp.includes("frame-ancestors") ? "pass" : "missing",
    value: xfo || (csp.includes("frame-ancestors") ? "via CSP frame-ancestors" : "—"),
    weight: 10,
    points: xfo || csp.includes("frame-ancestors") ? 10 : 0,
    note: xfo || csp.includes("frame-ancestors") ? "Protects against clickjacking." : "Set DENY or SAMEORIGIN.",
  });

  const ref = get("referrer-policy");
  checks.push({
    header: "referrer-policy",
    label: "Referrer-Policy",
    status: ref ? "pass" : "missing",
    value: ref || "—",
    weight: 10,
    points: ref ? 10 : 0,
    note: ref ? "Controls referrer leakage." : "Use strict-origin-when-cross-origin.",
  });

  const perm = get("permissions-policy");
  checks.push({
    header: "permissions-policy",
    label: "Permissions-Policy",
    status: perm ? "pass" : "missing",
    value: perm ? perm.slice(0, 70) : "—",
    weight: 10,
    points: perm ? 10 : 0,
    note: perm ? "Restricts browser APIs." : "Explicitly disable unused features.",
  });

  const cc = get("cache-control");
  checks.push({
    header: "cache-control",
    label: "Cache-Control",
    status: cc ? "pass" : "warn",
    value: cc || "—",
    weight: 10,
    points: cc ? 10 : 4,
    note: cc ? "Explicit edge/browser caching directive." : "Declare caching policy explicitly.",
  });

  const acao = get("access-control-allow-origin");
  checks.push({
    header: "access-control-allow-origin",
    label: "CORS Policy",
    status: acao === "*" ? "warn" : acao ? "pass" : "pass",
    value: acao || "Same-origin (not exposed)",
    weight: 5,
    points: acao === "*" ? 3 : 5,
    note: acao === "*" ? "Wildcard CORS allows any origin (fine for public APIs)." : acao ? "Scoped cross-origin access." : "Not open to arbitrary cross-origin reads.",
  });

  const score = checks.reduce((sum, c) => sum + c.points, 0);
  const grade: SecurityAudit["grade"] =
    score >= 92 ? "A+" : score >= 80 ? "A" : score >= 65 ? "B" : score >= 50 ? "C" : score >= 35 ? "D" : "F";
  return { score, grade, checks };
}

function typeOfVal(v: unknown): string {
  if (v === null) return "null";
  if (Array.isArray(v)) return "array";
  return typeof v;
}

export function diffJson(left: unknown, right: unknown, path = "", maxEntries = 80): DiffEntry[] {
  const out: DiffEntry[] = [];
  const walk = (a: unknown, b: unknown, cur: string) => {
    if (out.length >= maxEntries) return;
    const ta = typeOfVal(a);
    const tb = typeOfVal(b);
    if (ta !== tb) {
      out.push({ path: cur || "(root)", kind: "type_changed", left: a, right: b });
      return;
    }
    if (ta === "object") {
      const oa = a as Record<string, unknown>;
      const ob = b as Record<string, unknown>;
      const keys = new Set([...Object.keys(oa), ...Object.keys(ob)]);
      for (const k of keys) {
        if (out.length >= maxEntries) break;
        const nextPath = cur ? `${cur}.${k}` : k;
        if (!(k in oa)) {
          out.push({ path: nextPath, kind: "added", left: undefined, right: ob[k] });
        } else if (!(k in ob)) {
          out.push({ path: nextPath, kind: "removed", left: oa[k], right: undefined });
        } else {
          walk(oa[k], ob[k], nextPath);
        }
      }
      return;
    }
    if (ta === "array") {
      const aa = a as unknown[];
      const ab = b as unknown[];
      const len = Math.max(aa.length, ab.length);
      for (let i = 0; i < len && out.length < maxEntries; i++) {
        const nextPath = `${cur}[${i}]`;
        if (i >= aa.length) {
          out.push({ path: nextPath, kind: "added", left: undefined, right: ab[i] });
        } else if (i >= ab.length) {
          out.push({ path: nextPath, kind: "removed", left: aa[i], right: undefined });
        } else {
          walk(aa[i], ab[i], nextPath);
        }
      }
      return;
    }
    if (a !== b) {
      out.push({ path: cur || "(root)", kind: "changed", left: a, right: b });
    }
  };
  walk(left, right, path);
  return out;
}

export async function runProbe(
  rawUrl: string,
  runsInput = 4,
  edgeColo = "EDGE",
  fetchImpl: typeof fetch = fetch
): Promise<ProbeResult> {
  const valid = validateTargetUrl(rawUrl);
  if (!valid.ok) {
    throw new Error(valid.error);
  }
  const urlStr = valid.url.toString();
  const runsCount = Math.min(5, Math.max(1, Math.round(Number(runsInput) || 3)));
  const runs: ProbeRun[] = [];

  let finalUrl = urlStr;
  let status = 0;
  let statusText = "";
  let contentType = "";
  let lastBytes = 0;
  let lastBody = "";
  let headerMap: Record<string, string> = {};

  for (let i = 1; i <= runsCount; i++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8000);
    const t0 = performance.now();
    try {
      const resp = await fetchImpl(urlStr, {
        method: "GET",
        redirect: "follow",
        headers: {
          "User-Agent": "EdgeProbe-SVB/1.0 (Cloudflare Workers)",
          "Accept": "application/json, text/plain;q=0.9, */*;q=0.5",
        },
        signal: controller.signal,
      });
      const text = await resp.text();
      const dt = Math.round((performance.now() - t0) * 10) / 10;
      const bytes = new TextEncoder().encode(text).byteLength;
      runs.push({ run: i, status: resp.status, ok: resp.ok, latency_ms: dt, bytes });
      if (i === 1 || resp.ok) {
        finalUrl = resp.url || urlStr;
        status = resp.status;
        statusText = resp.statusText || "";
        contentType = resp.headers.get("content-type") || "";
        lastBytes = bytes;
        lastBody = text;
        headerMap = {};
        resp.headers.forEach((v, k) => {
          headerMap[k] = v;
        });
      }
    } catch (err: any) {
      const dt = Math.round((performance.now() - t0) * 10) / 10;
      runs.push({
        run: i,
        status: 0,
        ok: false,
        latency_ms: dt,
        bytes: 0,
        error: String(err?.name === "AbortError" ? "Timeout (8s)" : err?.message || err),
      });
    } finally {
      clearTimeout(timer);
    }
  }

  const okLatencies = runs.filter((r) => r.status > 0).map((r) => r.latency_ms);
  const sorted = [...okLatencies].sort((a, b) => a - b);
  const minMs = sorted.length ? sorted[0] : 0;
  const maxMs = sorted.length ? sorted[sorted.length - 1] : 0;
  const medianMs = computePercentile(sorted, 50);
  const p95Ms = computePercentile(sorted, 95);
  const warmAvg =
    runs.length > 1
      ? runs
          .slice(1)
          .filter((r) => r.status > 0)
          .reduce((a, b, _, arr) => a + b.latency_ms / arr.length, 0)
      : runs[0]?.latency_ms || 0;
  const coldDelta = runs.length > 1 ? Math.round((runs[0].latency_ms - warmAvg) * 10) / 10 : 0;

  let isJson = false;
  let jsonPreview: unknown = null;
  const truncated = lastBody.length > 12000;
  const rawPreview = lastBody.slice(0, 12000);
  if (contentType.includes("json") || rawPreview.trim().startsWith("{") || rawPreview.trim().startsWith("[")) {
    try {
      jsonPreview = JSON.parse(lastBody);
      isJson = true;
    } catch {
      isJson = false;
    }
  }

  const security = auditSecurityHeaders(headerMap);
  const safeUrl = urlStr.replace(/'/g, "'\\''");
  return {
    url: urlStr,
    final_url: finalUrl,
    method: "GET",
    runs_requested: runsCount,
    runs,
    stats: {
      min_ms: minMs,
      max_ms: maxMs,
      median_ms: medianMs,
      p95_ms: p95Ms,
      cold_vs_warm_delta_ms: coldDelta,
    },
    status,
    status_text: statusText,
    content_type: contentType || "unknown",
    bytes: lastBytes,
    is_json: isJson,
    json_preview: isJson ? jsonPreview : null,
    raw_preview: rawPreview,
    truncated,
    response_headers: headerMap,
    security,
    snippets: {
      curl: `curl -i -sS '${safeUrl}'`,
      fetch: `const res = await fetch(${JSON.stringify(urlStr)});\nconst data = await res.json();`,
    },
    edge_colo: edgeColo,
    probed_at: new Date().toISOString(),
  };
}
