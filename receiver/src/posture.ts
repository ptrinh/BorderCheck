// Cloudflare Zero Trust device posture: a "Custom service provider"
// integration (Cloudflare One > Integrations > Service providers > Custom).
// Cloudflare polls POST /posture/cloudflare with the devices its client (WARP)
// knows, and this answers a score from 0 to 100 for each, from BorderCheck's
// view of that machine. Access, Gateway network and HTTP policies then
// require a score ("Passed device posture checks"), so a machine that is not
// enrolled, fails a check, shows signs of compromise, has gone silent or was
// revoked loses access.
//
// Request:  {"devices": [{"device_id", "email", "serial_number", "mac_address", "virtual_ipv4", "hostname"}, …]}
//           (at most 1,000 per request)
// Response: {"result": {"<device_id>": {"s2s_id": "", "score": 0-100}, …}}, one entry per device asked about.
//
// Access: the path sits behind its own self-hosted Access application whose
// only policy is Service Auth with the service token given to the
// integration. Cloudflare then calls through Access, and this checks the
// Access JWT: signed by ACCESS_TEAM_DOMAIN's keys, for POSTURE_ACCESS_AUD, a
// service token (not a person), and if POSTURE_CLIENT_ID is set, one of those
// tokens (a list: several Zero Trust organisations can poll one portal).
// Unset POSTURE_ACCESS_AUD: 404 like any unknown path.
//
// Matching: by hardware serial number (the client sends it from v0.5.19);
// a device whose serial matches no machine is matched by email and short
// hostname instead. Several installs matching one device (BorderCheck was
// installed again on it): the one that reported last counts.
//
// Warnings of low severity are left out: they never take access away.
// Scores: 100 compliant; 90 warnings or errors only, within the role's
// access.warn_grace (7 days) of when they began; 70 a check fails, within
// access.fail_grace (3 days); 0 past those, and always for signs of
// compromise, silent (SILENT_DAYS, or the role's report.interval + 2 days when
// that is longer), revoked, never reported, not enrolled,
// or unknown. A posture rule "score >= 60" then gives a machine time to fix
// what it found and takes access away after; a compromised one loses it at once.
//
// POSTURE_CACHE_SECONDS: Cloudflare asks every minute and machines report
// every hour, so nearly every answer repeats the last. Set, an answer is kept
// that long (Cache API, per data centre) for the same client and device list,
// and the database is asked one thing only: whether anything changed since
// (POSTURE_STAMP: the last report received and the last entry of the audit
// log, two rows). A report or what an admin did (a revocation, another role,
// an edited policy) therefore counts at the next request, as without the
// cache; only time itself waits: a grace period that ran out, a machine gone
// silent or forgotten, up to that much later.

import { accessClaims } from "./auth";
import { config, type Env } from "./env";
import { json, readLimited, TooLarge } from "./ingest";
import { accessGrace, silentAfter } from "./roles";

export const MAX_POSTURE_DEVICES = 1000;
const MAX_POSTURE_BYTES = 1024 * 1024;

interface Device {
  device_id: string;
  email: string;
  serial: string;
  host: string;
}

export interface Candidate {
  install_id: string;
  email: string;
  hostname: string | null;
  serial: string | null;
  revoked_at: string | null;
  last_seen: string | null;
  enrolled_at: string | null;
  fail: number | null;
  warn: number | null;
  error: number | null;
  compromised_since: string | null;
  failing_since: string | null; // the oldest current fail began
  attention_since: string | null; // the oldest current error, or warning above low severity, began
  low_warn?: number | null; // current warnings of low severity: they never take access away
  policy: string | null; // the role's policy (access grace periods)
}

// CANDIDATE_SELECT: one row per enrollment with everything postureScore needs.
// Cloudflare asks every minute, so what this reads is most of the database's
// daily rows: the checks are looked at only for a machine whose counts say
// there is something to find, and then through checks_by_status, which holds
// the answer without the rows of the checks that pass.
export const CANDIDATE_SELECT = `SELECT e.install_id, e.email, COALESCE(m.hostname, e.hostname) AS hostname, COALESCE(m.serial, e.serial) AS serial,
                  e.revoked_at, m.last_seen, e.enrolled_at, m.fail, m.warn, m.error, m.compromised_since, r.policy,
                  CASE WHEN m.fail > 0 THEN (SELECT MIN(c.since) FROM checks c WHERE c.install_id = e.install_id AND c.status = 'fail') END AS failing_since,
                  CASE WHEN m.warn > 0 OR m.error > 0 THEN (SELECT MIN(c.since) FROM checks c WHERE c.install_id = e.install_id AND c.status IN ('error', 'warn') AND NOT (c.status = 'warn' AND c.severity = 'low')) END AS attention_since,
                  CASE WHEN m.warn > 0 THEN (SELECT COUNT(*) FROM checks c WHERE c.install_id = e.install_id AND c.status = 'warn' AND c.severity = 'low') END AS low_warn
           FROM enrollments e LEFT JOIN machines m ON m.install_id = e.install_id LEFT JOIN roles r ON r.id = e.role_id`;

export const SCORE = { ok: 100, attentionGrace: 90, failingGrace: 70, none: 0 } as const;

const s = (v: unknown, max: number) => (typeof v === "string" ? v.trim().slice(0, max) : "");
// The short hostname: "Kiens-MacBook-Pro.local" and "kiens-macbook-pro" are the same machine.
export const shortHost = (h: string | null | undefined) => (h ?? "").trim().toLowerCase().split(".")[0];

export function postureScore(c: Candidate, env: Env, now: Date): number {
  const silentIso = new Date(now.getTime() - silentAfter(c.policy, config(env).silentDays)).toISOString();
  // Signs of compromise: no grace, ever.
  if (c.compromised_since || c.revoked_at || !c.last_seen || c.last_seen < silentIso) return SCORE.none;
  const grace = accessGrace(c.policy);
  const within = (since: string | null, ms: number) => !!since && now.getTime() - Date.parse(since) < ms;
  if ((c.fail ?? 0) > 0) return within(c.failing_since, grace.fail) ? SCORE.failingGrace : SCORE.none;
  if ((c.warn ?? 0) - (c.low_warn ?? 0) > 0 || (c.error ?? 0) > 0) return within(c.attention_since, grace.warn) ? SCORE.attentionGrace : SCORE.none;
  return SCORE.ok;
}

// postureClientAllowed: POSTURE_CLIENT_ID unset lets any service token through
// (Access already let only the application's tokens in); set, it lists the
// allowed client IDs, separated by commas or spaces: one per Zero Trust
// organisation polling this portal (each with its own integration and token).
export function postureClientAllowed(env: Env, client: string): boolean {
  const ids = (env.POSTURE_CLIENT_ID ?? "").split(/[\s,]+/).filter(Boolean);
  return ids.length === 0 || ids.includes(client);
}

export async function handlePosture(req: Request, env: Env, now = new Date()): Promise<Response> {
  if (!env.POSTURE_ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return json({ error: "not found" }, 404);
  if (req.method !== "POST") return json({ error: "method not allowed" }, 405, { allow: "POST" });
  const claims = await accessClaims(req, env, env.POSTURE_ACCESS_AUD, now.getTime());
  // Only a service token: a person's Access session must not read postures.
  const client = typeof claims?.common_name === "string" ? claims.common_name : "";
  if (!claims || !client || claims.email || !postureClientAllowed(env, client)) {
    return json({ error: "unauthorized" }, 401);
  }
  let body: unknown;
  try {
    body = JSON.parse(await readLimited(req, MAX_POSTURE_BYTES));
  } catch (e) {
    if (e instanceof TooLarge) return json({ error: "too large" }, 413);
    return json({ error: "bad request: JSON expected" }, 400);
  }
  const list = (body as { devices?: unknown })?.devices;
  if (!Array.isArray(list)) return json({ error: 'bad request: "devices" must be an array' }, 400);
  if (list.length > MAX_POSTURE_DEVICES) return json({ error: `bad request: at most ${MAX_POSTURE_DEVICES} devices` }, 400);
  const devices: Device[] = [];
  for (const d of list) {
    const o = (d && typeof d === "object" ? d : {}) as Record<string, unknown>;
    const id = s(o.device_id, 128);
    if (!id) continue;
    devices.push({ device_id: id, email: s(o.email, 254).toLowerCase(), serial: s(o.serial_number, 64).toUpperCase(), host: shortHost(s(o.hostname, 255)) });
  }

  const ttl = config(env).postureCache;
  const cacheKey = ttl > 0 ? await postureCacheKey(req.url, client, devices) : null;
  let stamp = "";
  if (cacheKey) {
    const s = await env.DB.prepare(POSTURE_STAMP).first<{ seen: string | null; audit: number | null }>();
    stamp = `${s?.seen ?? ""}/${s?.audit ?? 0}`;
    const hit = await caches.default.match(cacheKey);
    if (hit && hit.headers.get(STAMP_HEADER) === stamp) {
      return new Response(hit.body, { status: 200, headers: { "content-type": "application/json", "cache-control": "no-store" } });
    }
  }

  const serials = [...new Set(devices.map((d) => d.serial).filter(Boolean))];
  const emails = [...new Set(devices.map((d) => d.email).filter(Boolean))];
  const rows = serials.length || emails.length
    ? (
        await env.DB.prepare(
          `${CANDIDATE_SELECT}
           WHERE upper(COALESCE(m.serial, e.serial)) IN (SELECT value FROM json_each(?1))
              OR lower(e.email) IN (SELECT value FROM json_each(?2))`,
        ).bind(JSON.stringify(serials), JSON.stringify(emails)).all<Candidate>()
      ).results
    : [];
  const bySerial = new Map<string, Candidate[]>();
  const byEmailHost = new Map<string, Candidate[]>();
  const add = (m: Map<string, Candidate[]>, k: string, c: Candidate) => m.set(k, [...(m.get(k) ?? []), c]);
  for (const c of rows) {
    if (c.serial) add(bySerial, c.serial.toUpperCase(), c);
    if (c.hostname) add(byEmailHost, `${c.email.toLowerCase()}\u0000${shortHost(c.hostname)}`, c);
  }

  const result: Record<string, { s2s_id: string; score: number }> = {};
  const matched: { d: string; i: string; s: number }[] = [];
  for (const d of devices) {
    const found = (d.serial && bySerial.get(d.serial)) || (d.email && d.host && byEmailHost.get(`${d.email}\u0000${d.host}`)) || [];
    // A reinstall leaves the old install behind with its old failures: the
    // install heard from last is what the computer runs now.
    const at = (c: Candidate) => c.last_seen ?? c.enrolled_at ?? "";
    const latest = found.reduce<Candidate | null>((a, c) => (!a || at(c) > at(a) ? c : a), null);
    const score = latest ? postureScore(latest, env, now) : 0;
    result[d.device_id] = { s2s_id: "", score };
    matched.push({ d: d.device_id, i: latest?.install_id ?? "", s: score });
  }
  // Remembered for /blocked (blocked.ts). The scores are the answer: a
  // failure to remember them must not take it away.
  if (matched.length) {
    try {
      await env.DB.prepare(
        `INSERT INTO posture_devices (device_id, install_id, score, seen_at)
         SELECT value ->> 'd', value ->> 'i', value ->> 's', ?2 FROM json_each(?1) WHERE true
         ON CONFLICT(device_id) DO UPDATE SET install_id = excluded.install_id, score = excluded.score, seen_at = excluded.seen_at
         WHERE install_id <> excluded.install_id OR score <> excluded.score`,
      ).bind(JSON.stringify(matched), now.toISOString()).run();
    } catch (e) {
      console.error("posture_devices:", e);
    }
  }
  if (cacheKey) {
    try {
      await caches.default.put(cacheKey, new Response(JSON.stringify({ result }), { headers: { "content-type": "application/json", "cache-control": `max-age=${ttl}`, [STAMP_HEADER]: stamp } }));
    } catch (e) {
      console.error("posture cache:", e);
    }
  }
  return json({ result }, 200, { "cache-control": "no-store" });
}

// What a kept answer is good for: both are read from an index's end.
const POSTURE_STAMP = "SELECT (SELECT MAX(last_seen) FROM machines) AS seen, (SELECT MAX(id) FROM audit) AS audit";
const STAMP_HEADER = "x-bordercheck-stamp";

// postureCacheKey: the client and what it asked about, in any order. The URL
// is this Worker's own and never answered from outside: every request to the
// hostname runs the Worker, which checks the Access token before it looks.
async function postureCacheKey(url: string, client: string, devices: Device[]): Promise<Request> {
  const asked = devices.map((d) => [d.device_id, d.email, d.serial, d.host]).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const sum = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify([client, asked])));
  const hex = [...new Uint8Array(sum)].map((b) => b.toString(16).padStart(2, "0")).join("");
  return new Request(new URL(`/posture/cloudflare/cached/${hex}`, url), { method: "GET" });
}
