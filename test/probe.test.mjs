import test from "node:test";
import assert from "node:assert/strict";
import { build } from "esbuild";

await build({
  entryPoints: ["src/probe.ts"],
  bundle: true,
  format: "esm",
  platform: "node",
  outfile: "dist/probe.test.mjs",
});

const { validateTargetUrl, auditSecurityHeaders, diffJson, runProbe } = await import("../dist/probe.test.mjs");

test("SSRF guard blocks private IPs, localhost, and non-HTTPS", () => {
  for (const bad of [
    "http://127.0.0.1/admin",
    "https://localhost:8080/secret",
    "https://169.254.169.254/latest/meta-data",
    "https://192.168.1.1/status",
    "https://10.0.0.5/internal",
    "ftp://example.com/file",
    "https://service.local/api",
  ]) {
    const r = validateTargetUrl(bad);
    assert.equal(r.ok, false, `Should reject ${bad}`);
  }
  const ok = validateTargetUrl("https://api.open-meteo.com/v1/forecast");
  assert.equal(ok.ok, true);
});

test("auditSecurityHeaders scores strong headers higher than empty headers", () => {
  const weak = auditSecurityHeaders({});
  const strong = auditSecurityHeaders({
    "strict-transport-security": "max-age=31536000; includeSubDomains",
    "content-security-policy": "default-src 'self'",
    "x-content-type-options": "nosniff",
    "x-frame-options": "DENY",
    "referrer-policy": "strict-origin-when-cross-origin",
    "permissions-policy": "camera=(), microphone=()",
    "cache-control": "public, max-age=60",
  });
  assert.ok(strong.score >= 95, `Expected strong >= 95, got ${strong.score}`);
  assert.equal(strong.grade, "A+");
  assert.ok(weak.score < 20, `Expected weak < 20, got ${weak.score}`);
});

test("diffJson identifies added, removed, changed, and type_changed nested keys", () => {
  const a = { city: "NYC", temp: 10, meta: { ok: true, old: 1 }, count: 5 };
  const b = { city: "Tokyo", temp: 14, meta: { ok: true, added: "x" }, count: "5" };
  const diffs = diffJson(a, b);
  const byPath = Object.fromEntries(diffs.map((d) => [d.path, d.kind]));
  assert.equal(byPath["city"], "changed");
  assert.equal(byPath["temp"], "changed");
  assert.equal(byPath["meta.old"], "removed");
  assert.equal(byPath["meta.added"], "added");
  assert.equal(byPath["count"], "type_changed");
});

test("live probe succeeds against Open-Meteo API", async () => {
  const res = await runProbe(
    "https://api.open-meteo.com/v1/forecast?latitude=40.71&longitude=-74.01&current_weather=true",
    2,
    "TEST"
  );
  assert.equal(res.status, 200);
  assert.equal(res.is_json, true);
  assert.equal(res.runs.length, 2);
  assert.ok(res.stats.median_ms > 0);
  assert.ok(res.security.score >= 0 && res.security.score <= 100);
});
