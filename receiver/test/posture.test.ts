import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { resetAccessKeys } from "../src/auth";
import { adminPost, BASE, call, enrolled, env, post, report, result } from "./helpers";

// Cloudflare Zero Trust custom device posture: /posture/cloudflare.

const TEAM = "sample.cloudflareaccess.com";
const AUD = "posture-aud-5678";
const CLIENT = "abc123.access";
const E = { ACCESS_TEAM_DOMAIN: TEAM, POSTURE_ACCESS_AUD: AUD };

let keys: CryptoKeyPair;
let jwk: JsonWebKey;
const b64url = (b: ArrayBuffer | Uint8Array) =>
  btoa(String.fromCharCode(...new Uint8Array(b instanceof Uint8Array ? b : new Uint8Array(b))))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/, "");
const text = (o: unknown) => b64url(new TextEncoder().encode(JSON.stringify(o)));
async function jwt(claims: Record<string, unknown>) {
  const head = text({ alg: "RS256", kid: "k1", typ: "JWT" });
  const body = text(claims);
  const sig = await crypto.subtle.sign("RSASSA-PKCS1-v1_5", keys.privateKey, new TextEncoder().encode(`${head}.${body}`));
  return `${head}.${body}.${b64url(sig)}`;
}
const service = (extra: Record<string, unknown> = {}) => ({
  aud: [AUD], iss: `https://${TEAM}`, exp: Math.floor(Date.now() / 1000) + 600, common_name: CLIENT, ...extra,
});

beforeAll(async () => {
  keys = (await crypto.subtle.generateKey(
    { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;
  jwk = (await crypto.subtle.exportKey("jwk", keys.publicKey)) as JsonWebKey;
});

const realFetch = globalThis.fetch;
function stubCerts() {
  vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input instanceof Request ? input.url : input);
    if (url === `https://${TEAM}/cdn-cgi/access/certs`) return Response.json({ keys: [{ ...jwk, kid: "k1", alg: "RS256" }] });
    return realFetch(input, init);
  });
}
afterEach(() => {
  vi.restoreAllMocks();
  resetAccessKeys();
});

async function ask(devices: unknown[], claims = service(), e: Record<string, string> = E) {
  const res = await call(
    new Request(`${BASE}/posture/cloudflare`, {
      method: "POST",
      headers: { "content-type": "application/json", "cf-access-jwt-assertion": await jwt(claims) },
      body: JSON.stringify({ devices }),
    }),
    e,
  );
  return { status: res.status, body: res.status === 200 ? await res.json<any>() : null };
}

const dev = (id: string, o: Record<string, string> = {}) => ({ device_id: id, email: "", serial_number: "", mac_address: "", virtual_ipv4: "", hostname: "", ...o });
const host = (serial: string, hostname = "an-mbp") => ({ host: { os: "darwin", arch: "arm64", hostname, serial } });

describe("device posture for Cloudflare Zero Trust", () => {
  it("scores machines by serial, then by email and hostname", async () => {
    stubCerts();
    const ok = await enrolled("ok@domain.com", "Dev");
    const failing = await enrolled("fail@domain.com", "Dev");
    const warn = await enrolled("warn@domain.com", "Dev");
    const comp = await enrolled("comp@domain.com", "Dev");
    const revoked = await enrolled("rev@domain.com", "Dev");
    const silent = await enrolled("old@domain.com", "Dev");
    const byName = await enrolled("name@domain.com", "Dev");
    const send = (m: { token: string }, extra: Record<string, unknown>, results: unknown[]) => post(report(extra, results), { token: m.token });
    await send(ok, host("C02OK"), [result("firewall", "pass")]);
    await send(failing, host("C02FAIL"), [result("firewall", "fail", { severity: "high" })]);
    await send(warn, host("C02WARN"), [result("firewall", "warn")]);
    await send(comp, { ...host("C02COMP"), compromised: true, compromise_checks: ["startup"] }, [result("startup", "fail", { compromise: [{ what: { key: "compromise.startupDownloadRun" } }] })]);
    await send(revoked, host("C02REV"), [result("firewall", "pass")]);
    await send(silent, host("C02OLD"), [result("firewall", "pass")]);
    await send(byName, host("", "Name-MBP"), [result("firewall", "pass")]);
    await adminPost(`/admin/machine/${revoked.install_id}/revoke`);
    await env.DB.prepare("UPDATE machines SET last_seen = '2020-01-01T00:00:00Z' WHERE install_id = ?").bind(silent.install_id).run();

    const r = await ask([
      dev("d-ok", { serial_number: "c02ok" }), // case does not matter
      dev("d-fail", { serial_number: "C02FAIL" }),
      dev("d-warn", { serial_number: "C02WARN" }),
      dev("d-comp", { serial_number: "C02COMP" }),
      dev("d-rev", { serial_number: "C02REV" }),
      dev("d-old", { serial_number: "C02OLD" }),
      dev("d-name", { email: "Name@domain.com", hostname: "name-mbp.local" }),
      dev("d-unknown", { serial_number: "NOPE", email: "x@domain.com" }),
      dev("d-blank"),
    ]);
    expect(r.status).toBe(200);
    const score = Object.fromEntries(Object.entries(r.body.result).map(([k, v]: [string, any]) => [k, v.score]));
    // Fresh fail and warning: within their grace; compromised: never.
    expect(score).toEqual({ "d-ok": 100, "d-fail": 70, "d-warn": 90, "d-comp": 0, "d-rev": 0, "d-old": 0, "d-name": 100, "d-unknown": 0, "d-blank": 0 });
    expect(r.body.result["d-ok"].s2s_id).toBe("");

    // Past the grace (defaults: 3 days for a fail, 7 for a warning): 0.
    const back = (id: string, days: number) =>
      env.DB.prepare("UPDATE checks SET since = ? WHERE install_id = ?").bind(new Date(Date.now() - days * 86400_000).toISOString(), id).run();
    await back(failing.install_id, 2.9);
    await back(warn.install_id, 6.9);
    let s2 = (await ask([dev("f", { serial_number: "C02FAIL" }), dev("w", { serial_number: "C02WARN" })])).body.result;
    expect([s2.f.score, s2.w.score]).toEqual([70, 90]);
    await back(failing.install_id, 3.1);
    await back(warn.install_id, 7.1);
    s2 = (await ask([dev("f", { serial_number: "C02FAIL" }), dev("w", { serial_number: "C02WARN" })])).body.result;
    expect([s2.f.score, s2.w.score]).toEqual([0, 0]);
  });

  it("takes the grace periods from the role's access section", async () => {
    stubCerts();
    const m = await enrolled("an@domain.com", "Strict");
    await env.DB.prepare("UPDATE roles SET policy = ? WHERE id = ?")
      .bind(JSON.stringify({ access: { warn_grace: "720h", fail_grace: "0" } }), m.roleId).run();
    await post(report(host("C02S"), [result("firewall", "fail", { severity: "high" })]), { token: m.token });
    expect((await ask([dev("d", { serial_number: "C02S" })])).body.result.d.score).toBe(0); // no grace for a fail
    await post(report(host("C02S"), [result("firewall", "warn")]), { token: m.token });
    await env.DB.prepare("UPDATE checks SET since = ? WHERE install_id = ?").bind(new Date(Date.now() - 20 * 86400_000).toISOString(), m.install_id).run();
    expect((await ask([dev("d", { serial_number: "C02S" })])).body.result.d.score).toBe(90); // 30 days for a warning
  });

  it("POSTURE_CACHE_SECONDS: the same device list is answered from the cache, another list is not", async () => {
    stubCerts();
    const cached = { ...E, POSTURE_CACHE_SECONDS: "900" };
    const m = await enrolled("cache@domain.com", "Dev");
    await post(report(host("CACHE1"), [result("firewall", "pass")]), { token: m.token });
    const a = dev("a", { serial_number: "CACHE1" });
    const b = dev("b", { serial_number: "nobody" });
    expect((await ask([a, b], service(), cached)).body.result).toEqual({ a: { s2s_id: "", score: 100 }, b: { s2s_id: "", score: 0 } });
    await env.DB.prepare("UPDATE machines SET compromised_since = ? WHERE install_id = ?").bind(new Date().toISOString(), m.install_id).run();
    // The same list, in another order: the kept answer.
    expect((await ask([b, a], service(), cached)).body.result.a.score).toBe(100);
    // A report came in: the kept answer is no longer good.
    await env.DB.prepare("UPDATE machines SET compromised_since = NULL WHERE install_id = ?").bind(m.install_id).run();
    await post(report(host("CACHE1"), [result("firewall", "fail", { severity: "high" })]), { token: m.token });
    expect((await ask([a, b], service(), cached)).body.result.a.score).toBe(70);
    // So is one from before an admin's change.
    await adminPost(`/admin/machine/${m.install_id}/revoke`);
    expect((await ask([a, b], service(), cached)).body.result.a.score).toBe(0);
    // Another client, another list, or the cache off: the database.
    expect((await ask([a, b], service({ common_name: "other.access" }), cached)).body.result.a.score).toBe(0);
    expect((await ask([a], service(), cached)).body.result.a.score).toBe(0);
    expect((await ask([a, b])).body.result.a.score).toBe(0);
  });

  it("installed again on the same computer: the install that reported last counts, not the one left behind", async () => {
    stubCerts();
    const old = await enrolled("an@domain.com", "Dev");
    const again = await enrolled("an@domain.com", "Dev");
    await post(report(host("C02AGAIN"), [result("firewall", "fail", { severity: "high" })]), { token: old.token });
    await env.DB.prepare("UPDATE checks SET since = '2020-01-01T00:00:00Z' WHERE install_id = ?").bind(old.install_id).run();
    await env.DB.prepare("UPDATE machines SET last_seen = ? WHERE install_id = ?").bind(new Date(Date.now() - 3600_000).toISOString(), old.install_id).run();
    expect((await ask([dev("d", { serial_number: "C02AGAIN" })])).body.result.d.score).toBe(0);
    await post(report(host("C02AGAIN"), [result("firewall", "pass")]), { token: again.token });
    expect((await ask([dev("d", { serial_number: "C02AGAIN" })])).body.result.d.score).toBe(100);
  });

  it("a warning of low severity never takes access away; one above low does, after its grace", async () => {
    stubCerts();
    const m = await enrolled("an@domain.com", "Dev");
    const score = async () => (await ask([dev("d", { serial_number: "C02LOW" })])).body.result.d.score;
    const old = () => env.DB.prepare("UPDATE checks SET since = '2020-01-01T00:00:00Z' WHERE install_id = ?").bind(m.install_id).run();
    await post(report(host("C02LOW"), [result("firewall", "warn", { severity: "low" })]), { token: m.token });
    await old();
    expect(await score()).toBe(100);
    await post(report(host("C02LOW"), [result("firewall", "warn", { severity: "low" }), result("sharing", "warn", { severity: "medium" })]), { token: m.token });
    expect(await score()).toBe(90); // the medium one began just now: the old low one does not start the clock
    await old();
    expect(await score()).toBe(0);
  });

  it("the serial from enrollment counts before the first report: still 0 (never reported)", async () => {
    stubCerts();
    const m = await enrolled("an@domain.com", "Dev");
    await env.DB.prepare("UPDATE enrollments SET serial = 'C02NEW' WHERE install_id = ?").bind(m.install_id).run();
    expect((await ask([dev("d", { serial_number: "C02NEW" })])).body.result.d.score).toBe(0);
  });

  it("only a service token through the posture Access app gets an answer", async () => {
    stubCerts();
    expect((await ask([dev("d")], service(), {})).status).toBe(404); // not set up
    expect((await ask([dev("d")], service({ email: "someone@domain.com" }))).status).toBe(401); // a person
    expect((await ask([dev("d")], service({ aud: ["other"] }))).status).toBe(401);
    expect((await ask([dev("d")], service({ common_name: "other.access" }), { ...E, POSTURE_CLIENT_ID: CLIENT })).status).toBe(401);
    expect((await ask([dev("d")], service(), { ...E, POSTURE_CLIENT_ID: CLIENT })).status).toBe(200);
    // Several organisations: a list of client IDs.
    const two = { ...E, POSTURE_CLIENT_ID: `${CLIENT}, second.access` };
    expect((await ask([dev("d")], service({ common_name: "second.access" }), two)).status).toBe(200);
    expect((await ask([dev("d")], service(), two)).status).toBe(200);
    expect((await ask([dev("d")], service({ common_name: "other.access" }), two)).status).toBe(401);
    const none = await call(new Request(`${BASE}/posture/cloudflare`, { method: "POST", body: "{}" }), E);
    expect(none.status).toBe(401);
    expect((await ask(Array.from({ length: 1001 }, (_, i) => dev(`d${i}`)))).status).toBe(400);
  });
});

describe("the access section of a role", () => {
  it("is validated, and never served to machines", async () => {
    const { validateRolePolicy } = await import("../src/roles");
    const now = new Date();
    expect(validateRolePolicy({ access: { warn_grace: "168h", fail_grace: "0" } }, now)).toEqual([]);
    for (const bad of [{ fail_grace: "3d" }, { warn_grace: "2161h" }, { extra: "1h" }]) {
      expect(validateRolePolicy({ access: bad }, now).length).toBeGreaterThan(0);
    }
    const m = await enrolled("an@domain.com", "Dev");
    await env.DB.prepare("UPDATE roles SET policy = ? WHERE id = ?").bind(JSON.stringify({ access: { fail_grace: "24h" } }), m.roleId).run();
    const { getPolicy } = await import("./helpers");
    const served = await (await getPolicy(m.token)).json<Record<string, unknown>>();
    expect(served.access).toBeUndefined();
    expect(served.report).toBeTruthy();
  });
});

describe("who may change the grace periods", () => {
  it("not MCP, not a named admin; spelling out the defaults is no change", async () => {
    const { MCP_ROLE_RULES, policyGuard } = await import("../src/fleet");
    expect(policyGuard({ access: { warn_grace: "168h", fail_grace: "72h" } }, {}, MCP_ROLE_RULES)).toEqual([]);
    expect(policyGuard({ access: { fail_grace: "720h" } }, {}, MCP_ROLE_RULES).join()).toContain("access");

    const { saveRole } = await import("../src/portal");
    const adminId = (await env.DB.prepare("INSERT INTO admins (name, token_hash, created_at, created_by) VALUES ('Kien', 'x', '2026-01-01', 'test') RETURNING id").first<number>("id"))!;
    const scope = { admin: adminId, roles: [] as number[] };
    const ok = await saveRole(env, "Kien", { name: "Mine", policyText: JSON.stringify({ access: { warn_grace: "168h" } }) }, {}, scope);
    expect(ok.ok).toBe(true);
    const longer = await saveRole(env, "Kien", { name: "Mine2", policyText: JSON.stringify({ access: { fail_grace: "720h" } }) }, {}, scope);
    expect(longer.ok).toBe(false);
    const owner = await saveRole(env, "admin token", { name: "Mine3", policyText: JSON.stringify({ access: { fail_grace: "720h" } }) });
    expect(owner.ok).toBe(true);
  });
});

describe("silence follows the role's report interval", () => {
  it("a weekly role gets interval + 2 days, a daily one SILENT_DAYS", async () => {
    const { silentAfter } = await import("../src/roles");
    const day = 86400_000;
    expect(silentAfter(JSON.stringify({ report: { interval: "168h" } }), 7)).toBe(9 * day);
    expect(silentAfter(JSON.stringify({ report: { interval: "24h" } }), 7)).toBe(7 * day);
    expect(silentAfter("{}", 7)).toBe(7 * day);
    expect(silentAfter("not json", 3)).toBe(3 * day);

    stubCerts();
    const m = await enrolled("an@domain.com", "Weekly");
    await env.DB.prepare("UPDATE roles SET policy = ? WHERE id = ?").bind(JSON.stringify({ report: { interval: "168h" } }), m.roleId).run();
    await post(report(host("C02W"), [result("firewall", "pass")]), { token: m.token });
    const ago = (days: number) => env.DB.prepare("UPDATE machines SET last_seen = ? WHERE install_id = ?").bind(new Date(Date.now() - days * day).toISOString(), m.install_id).run();
    await ago(8); // past SILENT_DAYS, before the weekly report + 2 days
    expect((await ask([dev("d", { serial_number: "C02W" })])).body.result.d.score).toBe(100);
    await ago(9.1);
    expect((await ask([dev("d", { serial_number: "C02W" })])).body.result.d.score).toBe(0);
  });
});

describe("/blocked: where an Access application sends a refused person", () => {
  it("is not there without device posture configured", async () => {
    expect((await call(new Request(`${BASE}/blocked`))).status).toBe(404);
  });

  it("says what to check, in the person's language, and looks nothing up", async () => {
    const res = await call(new Request(`${BASE}/blocked`, { headers: { cookie: "bc_lang=vi" } }), { ...env, ...E });
    expect(res.status).toBe(403);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.text();
    expect(body).toContain("Máy này chưa đủ điều kiện truy cập");
    expect(body).toContain("<code>bordercheck send -force</code>");
    expect(body).not.toContain('href="/admin');
    const en = await (await call(new Request(`${BASE}/blocked`), { ...env, ...E })).text();
    expect(en).toContain("This device does not yet qualify for access");
  });

  it("on a phone: what a phone needs, not the steps for a computer", async () => {
    const ua = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36";
    const res = await call(new Request(`${BASE}/blocked?why=device`, { headers: { cookie: "bc_lang=vi", "user-agent": ua } }), { ...env, ...E });
    expect(res.status).toBe(403);
    const t = await res.text();
    expect(t).toContain("Điện thoại này chưa đủ điều kiện truy cập");
    expect(t).toContain("Cloudflare One Agent");
    expect(t).toContain("<code>sample</code>"); // the team to sign in to
    expect(t).not.toMatch(/bordercheck send|warp-key|Cmd\+Q/);
    const computer = await (await call(new Request(`${BASE}/blocked?why=device`, { headers: { cookie: "bc_lang=vi" } }), { ...env, ...E })).text();
    expect(computer).not.toContain("Điện thoại này");
  });

  it("carries the folded Mac instructions: the command, never the keychain", async () => {
    const t = await (await call(new Request(`${BASE}/blocked`, { headers: { cookie: "bc_lang=vi" } }), { ...env, ...E })).text();
    expect(t).toContain("<details");
    expect(t).toContain("bordercheck warp-key");
    expect(t).not.toMatch(/Keychain|Private Key|keychain-key/);
  });

  it("tells a phone what a phone can do, and never lets it in", async () => {
    const at = (ua: string, q = "") => call(new Request(`${BASE}/blocked${q}`, { headers: { "user-agent": ua } }), { ...env, ...E });
    for (const ua of ["Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X)", "Mozilla/5.0 (Linux; Android 14; Pixel 8)"]) {
      const res = await at(ua);
      expect(res.status).toBe(403);
      const body = await res.text();
      expect(body).toContain("Install Cloudflare One Agent");
      expect(body).not.toContain("bordercheck send -force");
      expect(body).not.toContain("/cdn-cgi/access/logout");
      expect(await (await at(ua, "?why=account")).text()).toContain("/cdn-cgi/access/logout");
    }
    const desktop = await (await at("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)")).text();
    expect(desktop).toContain("bordercheck send -force");
    expect(desktop).not.toContain("Install Cloudflare One Agent");
  });

  it("only answers GET", async () => {
    expect((await call(new Request(`${BASE}/blocked`, { method: "POST" }), { ...env, ...E })).status).toBe(405);
  });
});

describe("/blocked on BLOCKED_MTLS_HOST: what this browser's client certificate says", () => {
  const M = { ...E, BLOCKED_MTLS_HOST: "bordercheck.example.com" };
  const withCert = (tls?: Record<string, string>) => {
    const req = new Request(`${BASE}/blocked`);
    if (tls) Object.defineProperty(req, "cf", { value: { tlsClientAuth: tls } });
    return req;
  };

  it("no certificate: the client and the certificate prompt, the rest dimmed", async () => {
    for (const tls of [undefined, { certPresented: "0", certVerified: "NONE" }]) {
      const body = await (await call(withCert(tls), { ...env, ...M })).text();
      expect(body).toContain("did not send this computer");
      expect(body.match(/<li class="off">/g)?.length).toBe(3);
    }
  });

  it("a verified certificate: the device is named and the first two steps are dimmed", async () => {
    const body = await (await call(withCert({ certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=01a1ef3c-bb78-1493-a545-880f660a4a74" }), { ...env, ...M })).text();
    expect(body).toContain("This computer was recognised");
    expect(body).toContain("<code>01a1ef3c-bb78-1493-a545-880f660a4a74</code>");
    expect(body.match(/<li class="off">/g)?.length).toBe(2);
  });

  it("a certificate Cloudflare did not accept, and a common name with markup, are text", async () => {
    const bad = await (await call(withCert({ certPresented: "1", certVerified: "FAILED:certificate has expired" }), { ...env, ...M })).text();
    expect(bad).toContain("was not accepted");
    expect(bad).toContain("FAILED:certificate has expired");
    const odd = await (await call(withCert({ certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=<script>x</script>" }), { ...env, ...M })).text();
    expect(odd).not.toContain("<script>x");
  });

  it("on another hostname of the portal: sent on to the mTLS hostname, with the refusing account", async () => {
    const res = await call(new Request("https://portal.example.workers.dev/blocked?kid=" + "a".repeat(64) + "&account_id=" + "b".repeat(32) + "&original_url=x.example%2F%22%3E"), { ...env, ...M });
    expect(res.status).toBe(302);
    expect(res.headers.get("location")).toBe(`https://bordercheck.example.com/blocked?account_id=${"b".repeat(32)}&kid=${"a".repeat(64)}`);
    const told = await call(new Request("https://portal.example.workers.dev/blocked?why=device&account_id=" + "b".repeat(32)), { ...env, ...M });
    expect(told.headers.get("location")).toBe(`https://bordercheck.example.com/blocked?why=device&account_id=${"b".repeat(32)}`);
    // A value that is not a hostname is ignored: the page, no redirect.
    expect((await call(new Request("https://portal.example.workers.dev/blocked"), { ...env, ...E, BLOCKED_MTLS_HOST: "x/y\"><" })).status).toBe(403);
  });

  it("an application of another account: a recognised computer is told about the team, an unseen certificate says nothing", async () => {
    const O = { ...M, BLOCKED_MTLS_ACCOUNT: "c".repeat(32) };
    const at = (acct: string, tls?: Record<string, string>) => {
      const req = new Request(`${BASE}/blocked?account_id=${acct}`);
      if (tls) Object.defineProperty(req, "cf", { value: { tlsClientAuth: tls } });
      return call(req, { ...env, ...O });
    };
    const ok = { certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=dev-1" };
    const other = await (await at("d".repeat(32), ok)).text();
    expect(other).toContain("another company");
    expect(other).not.toContain('class="off"');
    expect(other).not.toContain("/cdn-cgi/access/logout");
    const unseen = await (await at("d".repeat(32), { certPresented: "0", certVerified: "NONE" })).text();
    expect(unseen).not.toContain("did not send this computer");
    expect(unseen).not.toContain("another company");
    // The same account: the usual diagnosis.
    expect(await (await at("c".repeat(32), ok)).text()).not.toContain("another company");
  });

  it("without the var it says nothing about certificates", async () => {
    const body = await (await call(withCert({ certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=abc" }), { ...env, ...E })).text();
    expect(body).not.toContain("recognised");
    expect(body).not.toContain('class="off"');
  });
});

describe("/passed: what a machine that qualifies sees, behind its own Access application", () => {
  const PAUD = "passed-aud-9012";
  const P = { ...E, PASSED_ACCESS_AUD: PAUD };
  const person = (extra: Record<string, unknown> = {}) => ({
    aud: [PAUD], iss: `https://${TEAM}`, exp: Math.floor(Date.now() / 1000) + 600, email: "an@domain.com", ...extra,
  });
  const get = async (claims?: Record<string, unknown>, e: Record<string, string> = P) =>
    call(new Request(`${BASE}/passed`, { headers: claims ? { "cf-access-jwt-assertion": await jwt(claims) } : {} }), { ...env, ...e });

  it("is not there without its Access application, without a token, or for another application's token", async () => {
    stubCerts();
    expect((await get(person(), E)).status).toBe(404);
    expect((await get()).status).toBe(404);
    expect((await get(person({ aud: [AUD] }))).status).toBe(404);
    expect((await get(person({ exp: Math.floor(Date.now() / 1000) - 10 }))).status).toBe(404);
    // A service token is not a person at a computer.
    expect((await get(service({ aud: [PAUD] }))).status).toBe(404);
  });

  it("tells the person Access let in that the machine qualifies", async () => {
    stubCerts();
    const res = await get(person({ email: "<b>an</b>@domain.com" }));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = await res.text();
    expect(body).toContain("This device qualifies for access");
    expect(body).toContain("&lt;b&gt;an&lt;/b&gt;@domain.com");
    const viaTest = await call(new Request(`${BASE}/test`, { headers: { "cf-access-jwt-assertion": await jwt(person()) } }), { ...env, ...P });
    expect(viaTest.status).toBe(200);
    expect((await call(new Request(`${BASE}/test`), { ...env, ...P })).status).toBe(404);
  });
});

describe("/blocked with a recognised certificate: the computer's own result", () => {
  const M = { ...E, BLOCKED_MTLS_HOST: "bordercheck.example.com" };
  const open = async (device: string, host = BASE) => {
    const req = new Request(`${host}/blocked`);
    Object.defineProperty(req, "cf", { value: { tlsClientAuth: { certPresented: "1", certVerified: "SUCCESS", certSubjectDN: `CN=${device}` } } });
    return (await call(req, { ...env, ...M })).text();
  };

  it("shows what the matched install reported, and nothing for a device never asked about", async () => {
    stubCerts();
    const bad = await enrolled("bad@domain.com", "Dev");
    const fine = await enrolled("fine@domain.com", "Dev");
    await post(report(host("C02BAD", "bad-mbp"), [result("firewall", "fail", { severity: "high", fix: "Turn the firewall on" }), result("disk", "pass")]), { token: bad.token });
    await post(report(host("C02FINE", "fine-mbp"), [result("firewall", "pass"), result("updates", "warn", { severity: "low" })]), { token: fine.token });
    expect(await open("d-bad")).not.toContain("result for this computer");

    await ask([dev("d-bad", { serial_number: "C02BAD" }), dev("d-fine", { serial_number: "C02FINE" }), dev("d-none", { serial_number: "NOPE" })]);
    const b = await open("d-bad");
    expect(b).toContain("result for this computer");
    expect(b).toContain("bad-mbp");
    expect(b).toContain("Turn the firewall on");
    expect(b).not.toContain("Nothing here takes access away");
    expect(b).not.toContain("fine-mbp");

    const f = await open("d-fine");
    expect(f).toContain("Nothing here takes access away"); // a low warning does not count, and is still listed
    // The computer passes, so it is the account: a way to sign out and choose another, steps 1 to 4 dimmed.
    expect(f).toContain("Nothing is wrong that this page can see");
    expect(f).not.toContain("So it is the account");
    expect(f.match(/<li class="off">/g)?.length).toBe(5);
    expect(b).not.toContain("/cdn-cgi/access/logout");

    // The application's two deny URLs told apart. Refused before sign-in, yet recognised here and passing:
    // the browser did not identify the computer to the application. Refused after: the account, whatever else.
    const openWhy = async (device: string, why: string) => {
      const req = new Request(`${BASE}/blocked?why=${why}`);
      Object.defineProperty(req, "cf", { value: { tlsClientAuth: { certPresented: "1", certVerified: "SUCCESS", certSubjectDN: `CN=${device}` } } });
      return (await call(req, { ...env, ...M })).text();
    };
    const dv = await openWhy("d-fine", "device");
    expect(dv).toContain("did not get this computer");
    expect(dv).not.toContain("So it is the account");
    expect(dv).not.toContain("/cdn-cgi/access/logout");
    expect(dv.match(/<li class="off">/g)?.length).toBe(4);
    const acc = await openWhy("d-fine", "account");
    expect(acc).toContain("So it is the account");
    expect(acc).toContain(`<a class="btn primary" href="https://${TEAM}/cdn-cgi/access/logout">`);
    expect(acc.match(/<li class="off">/g)?.length).toBe(4);
    // The application the person had opened, when it is on one of the organisation's domains: sign-out returns to it.
    const back = async (orig: string) => {
      const req = new Request(`${BASE}/blocked?why=account&original_url=${encodeURIComponent(orig)}`);
      Object.defineProperty(req, "cf", { value: { tlsClientAuth: { certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=d-fine" } } });
      return (await call(req, { ...env, ...M, BLOCKED_APP_DOMAINS: "example.com, example.dev" })).text();
    };
    expect(await back("app.example.dev/a/b")).toContain(`/cdn-cgi/access/logout?returnTo=${encodeURIComponent("https://app.example.dev/a/b")}"`);
    for (const evil of ["evil.test/x", "example.com.evil.test", "notexample.com", "app.example.dev/?q=1", "app.example.dev/\"><script>"]) {
      expect(await back(evil)).toContain(`/cdn-cgi/access/logout">`);
    }
    const failing = await openWhy("d-bad", "account");
    expect(failing).toContain("So it is the account");
    expect(failing).toContain("/cdn-cgi/access/logout");
    expect(await openWhy("d-bad", "device")).not.toContain("So it is the account");
    expect(await openWhy("d-fine", "nonsense")).not.toContain("So it is the account"); // not told apart: no guess
    expect(f).toContain("<code class=\"muted\">updates</code>");
    expect(await open("d-none")).toContain("No BorderCheck install matches this computer");

    // Only where Cloudflare verified the certificate: not on the portal's other hostname.
    expect(await open("d-bad", "https://portal.example.workers.dev")).not.toContain("bad-mbp");

    await adminPost(`/admin/machine/${bad.install_id}/revoke`);
    await ask([dev("d-bad", { serial_number: "C02BAD" })]);
    expect(await open("d-bad")).toContain("enrollment was revoked");
  });
});

describe("/blocked through a relay: another organisation's certificates", () => {
  const ACCT = "e".repeat(32);
  const SECRET = "s".repeat(40);
  const R = {
    ...E,
    BLOCKED_MTLS_HOST: "bordercheck.example.com",
    BLOCKED_MTLS_ACCOUNT: "c".repeat(32),
    BLOCKED_RELAYS: JSON.stringify([{ account: ACCT, host: "bordercheck.other.example", team: "other.cloudflareaccess.com" }]),
    BLOCKED_RELAY_SECRET: SECRET,
  };
  const relayed = async (tls: Record<string, string>, o: { secret?: string; t?: number; host?: string; why?: string } = {}) => {
    const body = JSON.stringify({ a: ACCT, h: o.host ?? "bordercheck.other.example", t: o.t ?? Date.now(), tls });
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(o.secret ?? SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = [...new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)))].map((b) => b.toString(16).padStart(2, "0")).join("");
    return call(new Request(`https://portal.example.workers.dev/blocked?${o.why ? `why=${o.why}&` : ""}account_id=${ACCT}`, { headers: { "x-bordercheck-relay": body, "x-bordercheck-relay-sig": sig } }), { ...env, ...R });
  };
  const ok = { certPresented: "1", certVerified: "SUCCESS", certSubjectDN: "CN=dev-9" };

  it("a refusal by that organisation's application goes to its relay, from either hostname", async () => {
    for (const h of ["https://portal.example.workers.dev", BASE]) {
      const res = await call(new Request(`${h}/blocked?account_id=${ACCT}`), { ...env, ...R });
      expect(res.status).toBe(302);
      expect(res.headers.get("location")).toBe(`https://bordercheck.other.example/blocked?account_id=${ACCT}`);
    }
  });

  it("a signed result is the diagnosis, with that team's sign-out; anything else is the plain list and never a redirect", async () => {
    stubCerts();
    const m = await enrolled("other@domain.com", "Dev");
    await post(report(host("C02OTHER", "other-mbp"), [result("firewall", "pass")]), { token: m.token });
    await ask([dev("dev-9", { serial_number: "C02OTHER" })]);
    const page = await relayed(ok, { why: "account" });
    expect(page.status).toBe(403);
    const body = await page.text();
    expect(body).toContain("<code>dev-9</code>");
    expect(body).toContain("other-mbp");
    expect(body).toContain('href="https://other.cloudflareaccess.com/cdn-cgi/access/logout"');
    expect(body).not.toContain("another company's Cloudflare team");
    expect(await (await relayed({ certPresented: "0", certVerified: "NONE" })).text()).toContain("did not send this computer");

    for (const bad of [await relayed(ok, { secret: "x".repeat(40) }), await relayed(ok, { t: Date.now() - 5 * 60_000 }), await relayed(ok, { host: "evil.example" })]) {
      expect(bad.status).toBe(403);
      const t = await bad.text();
      expect(t).not.toContain("dev-9");
      expect(t).not.toContain("did not send this computer");
    }
  });
});
