// GET /blocked: where a Cloudflare Access application sends a person it did
// not let in (the application's custom deny URLs), for applications whose
// policy requires the BorderCheck posture score.
//
// Access tells this page nothing: not who was refused, not from which
// machine, not why (wrong account, no client certificate, score too low all
// land here). So the page is public, looks nothing up, and lists what to
// check. Without device posture configured (POSTURE_ACCESS_AUD) there is
// nothing to explain: 404 like any unknown path.
//
// One thing it can see for itself, on a hostname that is in its zone's mTLS
// hosts (BLOCKED_MTLS_HOST names it): whether this browser presents the
// device's client certificate, which is how Access tells devices apart in
// Posture only mode. A browser asks the person to pick a certificate as soon
// as it connects to such a hostname, so the page does not do that on its
// own: opened on any other hostname of the portal (workers.dev, say) it is
// the plain list with a "Diagnose" button, a link to the same page on the
// mTLS hostname. There it says which half of the list applies: no
// certificate (the client, or the certificate prompt), one Cloudflare did
// not accept, or a recognised device (BorderCheck's result, or the account).
// Cloudflare verified the certificate; its common name, the device ID, is
// shown and used for nothing else. Unset: no button, no diagnosis.

import { accessClaims } from "./auth";
import { resultCard } from "./dashboard";
import { config, DAY, type Env } from "./env";
import { type Html, html, layout, MARK, note, page } from "./html";
import type { I18n } from "./i18n";
import { json } from "./ingest";
import { parseReport, type Result, statusRank } from "./report";
import { GLYPH_OK } from "./selfreport";

export type Cert = { state: "none" } | { state: "rejected"; why: string } | { state: "ok"; device: string };

// certOf reads what Cloudflare's edge says about the client certificate
// (request.cf.tlsClientAuth). Anything unexpected reads as "none".
export function certOf(req: Request): Cert {
  return certFrom((req as { cf?: { tlsClientAuth?: Record<string, unknown> } }).cf?.tlsClientAuth);
}

function certFrom(t: Record<string, unknown> | undefined): Cert {
  const s = (v: unknown) => (typeof v === "string" ? v : "");
  if (!t || s(t.certPresented) !== "1") return { state: "none" };
  const verified = s(t.certVerified);
  if (verified !== "SUCCESS") return { state: "rejected", why: verified.slice(0, 80) || "?" };
  const cn = /(?:^|,)\s*CN=([^,]{1,80})/.exec(s(t.certSubjectDN));
  return { state: "ok", device: cn ? cn[1].trim() : "?" };
}

// mtlsHost: the configured hostname, if it is a plain hostname.
const mtlsHost = (env: Env) => (/^[a-z0-9.-]{1,253}$/.test(env.BLOCKED_MTLS_HOST ?? "") ? env.BLOCKED_MTLS_HOST! : "");
// seesCert: this request came in on the hostname where browsers present the certificate.
const seesCert = (req: Request, env: Env) => !!mtlsHost(env) && new URL(req.url).hostname === mtlsHost(env);

// macKeychain: on a Mac, in Posture only mode, a browser asks for an
// administrator's name and password every time it identifies the computer,
// until `bordercheck warp-key` has been run once. Folded: only Mac users with
// the prompt need it.
const macKeychain = (L: I18n) =>
  html`<details class="alt"><summary>${L.t("mac.summary")}</summary><div><p class="muted small">${L.t("mac.lead")}</p><ol class="steps">${(["mac.s1", "mac.s2", "mac.s3", "mac.s4"] as const).map(
    (k) => html`<li><span>${L.t(k)}</span></li>`,
  )}</ol><p class="muted small">${L.t("mac.cancelled")}</p></div></details>`;

// hideIcon: for people who pass and would rather not see the client's icon.
const hideIcon = (L: I18n) =>
  html`<details class="alt"><summary>${L.t("hide.summary")}</summary><div>${(["hide.mac", "hide.macOld", "hide.win"] as const).map(
    (k) => html`<p>${L.t(k)}</p>`,
  )}<p class="muted small">${L.t("hide.note")}</p></div></details>`;

// ownReport: BorderCheck's result for the computer whose certificate this
// request carried, so the person sees what to fix without asking anyone. The
// device ID is the certificate's common name, which Cloudflare verified; the
// install is the one /posture/cloudflare last matched to it. Nothing without
// that match: the page then stays the general list.
// `passes`: nothing in that result takes access away, so what refused the
// person is the account they signed in with.
async function ownReport(env: Env, L: I18n, device: string, now: number): Promise<{ body: Html | string; passes: boolean }> {
  const no = (body: Html | string) => ({ body, passes: false });
  let row: { install_id: string; hostname: string | null; revoked_at: string | null; last_seen: string | null; version: string | null; report: string | null; compromised_since: string | null } | null;
  let known: { install_id: string } | null;
  try {
    known = await env.DB.prepare("SELECT install_id FROM posture_devices WHERE device_id = ?").bind(device).first<{ install_id: string }>();
    if (!known) return no("");
    row = known.install_id
      ? await env.DB.prepare(
          `SELECT e.install_id, COALESCE(m.hostname, e.hostname) AS hostname, e.revoked_at, m.last_seen, m.version, m.report, m.compromised_since
           FROM enrollments e LEFT JOIN machines m ON m.install_id = e.install_id WHERE e.install_id = ?`,
        ).bind(known.install_id).first()
      : null;
  } catch (e) {
    console.error("blocked report:", e);
    return no("");
  }
  const head = html`<h2>${L.t("own.h")}</h2>`;
  if (!row) return no(html`${head}${note(L.t("own.unknown"), "s-warn")}`);
  if (row.revoked_at) return no(html`${head}${note(L.t("own.revoked"), "s-fail")}`);
  if (!row.last_seen || !row.report) return no(html`${head}${note(L.t("own.noReport"), "s-warn")}`);
  let problems: Result[] = [];
  try {
    problems = parseReport(JSON.parse(row.report)).results.filter((r) => ["fail", "error", "warn"].includes(r.status));
  } catch {
    return no(html`${head}${note(L.t("own.noReport"), "s-warn")}`);
  }
  // What takes access away first; warnings of low severity never do.
  const counts = (r: Result) => !(r.status === "warn" && r.severity === "low");
  problems.sort((a, b) => Number(counts(b)) - Number(counts(a)) || statusRank(a.status) - statusRank(b.status));
  const silent = row.last_seen < new Date(now - config(env).silentDays * DAY).toISOString();
  const clean = !problems.some(counts);
  const body = html`${head}<p class="muted small">${L.t("own.meta", { host: row.hostname || "?", ago: L.ago(row.last_seen, now), version: row.version || "?" })}</p>
${row.compromised_since ? note(L.t("own.compromised"), "s-fail") : ""}${silent ? note(L.t("own.silent"), "s-warn") : ""}
${clean ? note(L.t("own.clean"), "s-pass") : ""}${problems.map((r) => resultCard(L, r, undefined, now))}`;
  return { body, passes: clean && !silent && !row.compromised_since };
}

// Relays: another Zero Trust organisation's device certificates are verified
// only on a hostname of its own account, which this Worker cannot be on. A
// small Worker there (receiver/relay) reads request.cf.tlsClientAuth and
// fetches this page with it, signed with BLOCKED_RELAY_SECRET. BLOCKED_RELAYS
// lists them: [{"account": "<32 hex>", "host": "bordercheck.example.org",
// "team": "example.cloudflareaccess.com"}].
interface Relay {
  account: string;
  host: string;
  team: string;
}
const HOSTNAME = /^[a-z0-9.-]{1,253}$/;
function relayList(env: Env): Relay[] {
  try {
    const v: unknown = JSON.parse(env.BLOCKED_RELAYS || "[]");
    if (!Array.isArray(v)) return [];
    return v.filter(
      (r): r is Relay => !!r && typeof r === "object" && /^[0-9a-f]{32}$/.test(r.account) && HOSTNAME.test(r.host) && HOSTNAME.test(r.team),
    );
  } catch {
    return [];
  }
}

const RELAY_MAX_AGE = 60_000;
// relayOf: what a relay said about the certificate, if the signature is this
// portal's secret's, it is fresh, and it names a listed relay. Otherwise null.
async function relayOf(req: Request, env: Env, relays: Relay[], now: number): Promise<{ entry: Relay; tls: Record<string, unknown> } | null> {
  const body = req.headers.get("x-bordercheck-relay") ?? "";
  const sig = req.headers.get("x-bordercheck-relay-sig") ?? "";
  if (!env.BLOCKED_RELAY_SECRET || env.BLOCKED_RELAY_SECRET.length < 32 || !body || body.length > 4096 || !/^[0-9a-f]{64}$/.test(sig)) return null;
  const enc = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", enc.encode(env.BLOCKED_RELAY_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const raw = new Uint8Array(sig.match(/../g)!.map((h) => parseInt(h, 16)));
  if (!(await crypto.subtle.verify("HMAC", key, raw, enc.encode(body)))) return null;
  try {
    const p = JSON.parse(body) as { a?: unknown; h?: unknown; t?: unknown; tls?: unknown };
    if (typeof p.t !== "number" || Math.abs(now - p.t) > RELAY_MAX_AGE) return null;
    const entry = relays.find((r) => r.account === p.a && r.host === p.h);
    if (!entry) return null;
    return { entry, tls: p.tls && typeof p.tls === "object" ? (p.tls as Record<string, unknown>) : {} };
  } catch {
    return null;
  }
}

export async function blockedPage(req: Request, env: Env, L: I18n, now = Date.now()): Promise<Response> {
  if (!env.POSTURE_ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return json({ error: "not found" }, 404);
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  const url = new URL(req.url);
  // Cloudflare adds the refusing account's ID to the deny URL.
  const hex = (k: string) => (/^[0-9a-f]{32,64}$/.test(url.searchParams.get(k) ?? "") ? url.searchParams.get(k)! : "");
  const account = hex("account_id");
  // why: which of the application's two deny URLs this is, when they are told
  // apart ("…/blocked?why=account" for custom_deny_url, "?why=device" for
  // custom_non_identity_deny_url). "account": Access knew the person and no
  // policy lets them in. "device": it refused before asking who they are.
  // original_url: what the person had opened ("host/path", no scheme). Used
  // for links only when its host is one of BLOCKED_APP_DOMAINS or under one:
  // anyone can write this page's query string.
  const orig = url.searchParams.get("original_url") ?? "";
  const origHost = /^([a-z0-9-]+\.)+[a-z]{2,}(\/[A-Za-z0-9._~\/%-]{0,200})?$/.test(orig) ? orig.split("/")[0] : "";
  const mineApps = (env.BLOCKED_APP_DOMAINS ?? "").split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
  const app = origHost && mineApps.some((d) => origHost === d || origHost.endsWith("." + d)) ? `https://${orig}` : "";
  const why = ["account", "device"].includes(url.searchParams.get("why") ?? "") ? (url.searchParams.get("why") as "account" | "device") : "";
  // The diagnosis needs a hostname where browsers present the certificate:
  // go there at once, with what Cloudflare said about the refusal. An
  // application of an organisation with a relay: the relay's hostname. A
  // request that came through a relay is never sent on, whatever it carries.
  const relays = relayList(env);
  const viaRelay = req.headers.has("x-bordercheck-relay");
  const relay = viaRelay ? await relayOf(req, env, relays, now) : null;
  if (!viaRelay) {
    const there = relays.find((r) => r.account === account)?.host ?? (mtlsHost(env) && !seesCert(req, env) ? mtlsHost(env) : "");
    if (there && there !== url.hostname) {
      const to = new URL(`https://${there}/blocked`);
      if (why) to.searchParams.set("why", why);
      if (app) to.searchParams.set("original_url", orig);
      for (const k of ["account_id", "kid"]) if (hex(k)) to.searchParams.set(k, hex(k));
      return new Response(null, { status: 302, headers: { location: to.toString(), "cache-control": "no-store" } });
    }
  }
  // otherTeam: the application is in another Zero Trust organisation than the
  // one whose device certificates were verified here. A certificate seen
  // then belongs to a computer signed in to this team, which that
  // application does not know; none seen says nothing about it.
  const mine = relay ? relay.entry.account : viaRelay ? "" : /^[0-9a-f]{32}$/.test(env.BLOCKED_MTLS_ACCOUNT ?? "") ? env.BLOCKED_MTLS_ACCOUNT! : "";
  const otherTeam = !!account && !!mine && account !== mine;
  const seen = relay ? certFrom(relay.tls) : !viaRelay && seesCert(req, env) ? certOf(req) : undefined;
  const cert = otherTeam && seen?.state !== "ok" ? undefined : seen;
  // A phone or tablet: BorderCheck does not run there, and an application
  // lets one in by another policy (the Cloudflare One app, a recent iOS or
  // Android: docs/zero-trust.md). The User-Agent only chooses the words.
  const phone = /\b(iPhone|iPad|iPod|Android)\b/.test(req.headers.get("user-agent") ?? "");
  const own = cert?.state === "ok" && !phone ? await ownReport(env, L, cert.device, now) : { body: "", passes: false };
  // The computer passes: what is left is the account. The way out is to sign
  // out of Access and choose the account the application lets in.
  const team = relay ? relay.entry.team : HOSTNAME.test(env.ACCESS_TEAM_DOMAIN ?? "") ? env.ACCESS_TEAM_DOMAIN! : "";
  // returnTo: Access then goes back to the application, which asks who it is again.
  const signOut = team ? html`<div class="diag"><a class="btn primary" href="https://${team}/cdn-cgi/access/logout${app ? `?returnTo=${encodeURIComponent(app)}` : ""}">${L.t("blocked.signOut")}</a><p class="muted small">${L.t("blocked.signOutHint")}</p></div>` : "";
  // What is left when the computer is recognised here and passes. Access
  // said it refused the account: the account. It said it refused before
  // that: this browser did not identify the computer to the application
  // itself (it did here). It did not say (the page was opened or reloaded by
  // hand): nothing is wrong that this page can see; the application will say.
  const isAccount = !otherTeam && why === "account";
  const notSent = !otherTeam && why === "device" && own.passes;
  const fine = !otherTeam && why === "" && own.passes;
  const openApp = app ? html`<div class="diag"><a class="btn primary" href="${app}">${L.t("blocked.openApp")}</a></div>` : "";
  const accountNote = isAccount
    ? html`${note(L.t("blocked.accountCause"), "s-warn")}${signOut}`
    : notSent
      ? note(L.t("blocked.notSentToApp"), "s-warn")
      : fine
        ? html`${note(L.t("blocked.passesHere"), "s-pass")}${openApp}`
        : "";
  // Only picks the wording: a User-Agent is anyone's to write, and Access has already decided.
  if (/iPhone|iPad|iPod|Android/i.test(req.headers.get("user-agent") ?? "")) {
    const steps = ["blocked.phoneApp", "blocked.phoneOs", "blocked.phoneCert", "blocked.phonePolicy"] as const;
    const body = html`<div class="blocked"><div class="head"><span class="mark lg">${MARK}</span><p class="eyebrow">${L.t("blocked.eyebrow")}</p></div><h1>${L.t("blocked.h1")}</h1>
<p class="lead">${L.t("blocked.phoneLead")}</p>
${isAccount ? accountNote : ""}<div class="panel"><ol class="steps">${steps.map((k) => html`<li><span>${L.t(k)}</span></li>`)}</ol></div></div>`;
    return page(layout(L, L.s("blocked.title"), null, body), 403);
  }
  const found =
    isAccount
      ? html`${cert?.state === "ok" ? note(L.t(own.passes ? "blocked.recognisedPasses" : "blocked.recognisedHere", { device: cert.device }), "s-pass") : ""}${accountNote}`
      : cert?.state === "none"
        ? note(L.t("blocked.noCert"), "s-warn")
        : cert?.state === "rejected"
          ? note(L.t("blocked.badCert", { why: cert.why }), "s-fail")
          : cert?.state === "ok"
            ? otherTeam
              ? html`${note(L.t("blocked.recognisedHere", { device: cert.device }), "s-pass")}${note(L.t("blocked.otherTeam"), "s-warn")}`
              : html`${note(L.t(own.passes ? "blocked.recognisedPasses" : "blocked.recognised", { device: cert.device }), "s-pass")}${accountNote}`
            : "";
  if (phone) {
    const seenPhone = isAccount
      ? accountNote
      : cert?.state === "ok"
        ? note(L.t(otherTeam ? "blocked.otherTeam" : "blocked.phone.recognised", { device: cert.device }), "s-warn")
        : cert?.state === "rejected"
          ? note(L.t("blocked.badCert", { why: cert.why }), "s-fail")
          : note(L.t("blocked.phone.unknown"), "s-warn");
    const li = (body: unknown, dim = false) => html`<li${dim ? html` class="off"` : ""}><span>${body}</span></li>`;
    const known = cert?.state === "ok" || isAccount;
    const phoneBody = html`<div class="blocked"><div class="head"><span class="mark lg">${MARK}</span><p class="eyebrow">${L.t("blocked.eyebrow")}</p></div><h1>${L.t("blocked.phone.h1")}</h1>
<p class="lead">${L.t("blocked.phone.lead")}</p>
${seenPhone}<div class="panel"><ol class="steps">${li(L.t("blocked.phone.install", { team: team.split(".")[0] || "?" }), known)}${li(L.t("blocked.phone.os"), isAccount)}${li(L.t("blocked.phone.browser"), known)}${li(L.t("blocked.account"))}</ol></div>
<p class="muted small">${L.t("blocked.phone.help")}</p></div>`;
    return page(layout(L, L.s("blocked.title"), null, phoneBody), 403);
  }
  // The steps the finding rules out are dimmed, not removed: it is one request's view.
  const off = (n: number) => (otherTeam ? false : notSent ? n !== 2 : isAccount ? n <= 4 : fine ? true : cert?.state === "ok" ? n <= 2 : cert ? n >= 3 : false);
  const step = (n: number, body: unknown) => html`<li${off(n) ? html` class="off"` : ""}><span>${body}</span></li>`;
  const body = html`<div class="blocked"><div class="head"><span class="mark lg">${MARK}</span><p class="eyebrow">${L.t("blocked.eyebrow")}</p></div><h1>${L.t("blocked.h1")}</h1>
<p class="lead">${L.t(cert ? "blocked.leadSeen" : "blocked.lead")}</p>
${found}<div class="panel"><ol class="steps">${step(1, L.t("blocked.warp"))}${step(2, L.t("blocked.cert"))}${step(3, L.t("blocked.check"))}${step(4, L.t("blocked.send"))}${step(5, L.t("blocked.account"))}</ol></div>
${own.body ? html`<div class="own">${own.body}</div>` : ""}${macKeychain(L)}<p class="muted small">${L.t("blocked.help")}</p></div>`;
  // 403: this is what the person got instead of the application.
  return page(layout(L, L.s("blocked.title"), null, body), 403);
}

// GET /test (and /passed, its first name): the other half. An Access application in front of this path,
// with the same device posture requirement and /blocked as its deny URLs,
// makes one link to hand people: a machine that qualifies lands here, one
// that does not lands on /blocked. The page shows nothing about the machine;
// that Access let the request through is the whole message.
//
// The portal is also reachable without Access (workers.dev, or a mistake in
// the application), so the Access JWT is checked here: signed by
// ACCESS_TEAM_DOMAIN's keys, for PASSED_ACCESS_AUD, a person (an email).
// Anything else: 404, as if the page were not there. Unset
// PASSED_ACCESS_AUD: 404 too.
export async function passedPage(req: Request, env: Env, L: I18n, now = Date.now()): Promise<Response> {
  if (!env.PASSED_ACCESS_AUD || !env.ACCESS_TEAM_DOMAIN) return json({ error: "not found" }, 404);
  if (req.method !== "GET" && req.method !== "HEAD") return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });
  const claims = await accessClaims(req, env, env.PASSED_ACCESS_AUD, now);
  const email = typeof claims?.email === "string" ? claims.email.slice(0, 254) : "";
  if (!email) return json({ error: "not found" }, 404);
  const cert = seesCert(req, env) ? certOf(req) : undefined;
  const body = html`<div class="blocked"><div class="status-mark s-pass">${GLYPH_OK}</div><p class="eyebrow">${L.t("blocked.eyebrow")}</p><h1>${L.t("passed.h1")}</h1>
<p class="lead">${L.t("passed.lead", { email })}</p>
${cert?.state === "ok" ? html`<p class="muted small">${L.t("passed.device", { device: cert.device })}</p>` : ""}
<p class="muted small">${L.t("passed.keep")}</p>${macKeychain(L)}${hideIcon(L)}</div>`;
  return page(layout(L, L.s("passed.title"), null, body));
}
