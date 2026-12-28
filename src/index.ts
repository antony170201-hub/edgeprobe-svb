import { diffJson, runProbe, validateTargetUrl } from "./probe";

export interface Env {
  ASSETS: Fetcher;
}

const CORS: Record<string, string> = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", ...CORS },
  });
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    const url = new URL(request.url);
    const { pathname } = url;
    const colo = String((request as any).cf?.colo || "EDGE");

    if (request.method === "OPTIONS" && pathname.startsWith("/api/")) {
      return new Response(null, { status: 204, headers: CORS });
    }

    if (pathname === "/api/health" && request.method === "GET") {
      return json({
        ok: true,
        app: "EdgeProbe",
        runtime: "Cloudflare Workers",
        edge_colo: colo,
        privacy: "Zero storage — probe URLs and responses are never persisted.",
      });
    }

    if (pathname === "/api/probe" && request.method === "POST") {
      let body: any;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid JSON body." }, 400);
      }
      const check = validateTargetUrl(body?.url);
      if (!check.ok) {
        return json({ error: check.error }, 400);
      }
      try {
        const result = await runProbe(body.url, body?.runs ?? 4, colo);
        return json(result, 200);
      } catch (err: any) {
        return json({ error: String(err?.message || err) }, 502);
      }
    }

    if (pathname === "/api/diff" && request.method === "POST") {
      let body: any;
      try {
        body = await request.json();
      } catch {
        return json({ error: "Invalid JSON body." }, 400);
      }
      const cA = validateTargetUrl(body?.urlA);
      const cB = validateTargetUrl(body?.urlB);
      if (!cA.ok) return json({ error: `Left URL: ${cA.error}` }, 400);
      if (!cB.ok) return json({ error: `Right URL: ${cB.error}` }, 400);

      try {
        const [a, b] = await Promise.all([runProbe(body.urlA, 2, colo), runProbe(body.urlB, 2, colo)]);
        const leftObj = a.is_json ? a.json_preview : { raw_bytes: a.bytes, status: a.status };
        const rightObj = b.is_json ? b.json_preview : { raw_bytes: b.bytes, status: b.status };
        const diffs = diffJson(leftObj, rightObj, "", 80);
        return json({
          left: {
            url: a.url,
            status: a.status,
            median_ms: a.stats.median_ms,
            bytes: a.bytes,
            security_grade: a.security.grade,
            security_score: a.security.score,
          },
          right: {
            url: b.url,
            status: b.status,
            median_ms: b.stats.median_ms,
            bytes: b.bytes,
            security_grade: b.security.grade,
            security_score: b.security.score,
          },
          latency_winner: a.stats.median_ms <= b.stats.median_ms ? "left" : "right",
          security_winner:
            a.security.score === b.security.score ? "tie" : a.security.score > b.security.score ? "left" : "right",
          payload_delta_bytes: b.bytes - a.bytes,
          diff_count: diffs.length,
          diffs,
          edge_colo: colo,
        });
      } catch (err: any) {
        return json({ error: String(err?.message || err) }, 502);
      }
    }

    return env.ASSETS.fetch(request);
  },
};
