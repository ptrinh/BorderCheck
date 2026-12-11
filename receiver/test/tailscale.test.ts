import { describe, expect, it } from "vitest";
import { pushTailscale, TAILSCALE_ATTRIBUTE, tailscaleClients } from "../src/tailscale";
import { adminPost, enrolled, env, post, report, result } from "./helpers";

// Tailscale device posture: the machine's score as a custom attribute on its node.

// Made-up values, put together here so that no line looks like a real key to a secret scanner.
const fake = (id: string, secret: string) => ["tskey", "client", id, secret].join("-");
const SECRET_A = fake("kAAAA1CNTRL", "secretAAAA");
const SECRET_B = fake("kBBBB2CNTRL", "secretBBBB");
const E = { ...env, TAILSCALE_OAUTH: `${SECRET_A}, ${SECRET_B}` };
const host = (node: string, hostname = "an-mbp") => ({ host: { os: "darwin", arch: "arm64", hostname, tailscale_node: node } });

// A stand-in for Tailscale's API: tailnet A knows nodeA*, tailnet B nodeB*.
function tailscale() {
  const sets: { tailnet: string; node: string; value: number; expiry: string }[] = [];
  let tokens = 0;
  const send = async (input: string, init?: RequestInit) => {
    const url = new URL(input);
    if (url.pathname === "/api/v2/oauth/token") {
      tokens++;
      const id = new URLSearchParams(String(init?.body)).get("client_id");
      return Response.json({ access_token: `tok-${id}` });
    }
    const m = /^\/api\/v2\/device\/([^/]+)\/attributes\/(.+)$/.exec(url.pathname);
    if (!m || m[2] !== TAILSCALE_ATTRIBUTE) return new Response("?", { status: 400 });
    const tailnet = new Headers(init?.headers).get("authorization") === "Bearer tok-kAAAA1CNTRL" ? "A" : "B";
    if (!m[1].startsWith(`node${tailnet}`)) return new Response("{}", { status: 404 });
    const b = JSON.parse(String(init?.body)) as { value: number; expiry: string };
    sets.push({ tailnet, node: m[1], ...b });
    return Response.json({});
  };
  return { send, sets, tokens: () => tokens };
}

describe("Tailscale device posture", () => {
  it("reads client secrets, and does nothing without one", async () => {
    expect(tailscaleClients(E as never).map((c) => c.id)).toEqual(["kAAAA1CNTRL", "kBBBB2CNTRL"]);
    expect(tailscaleClients({ ...env, TAILSCALE_OAUTH: "nonsense, " } as never)).toEqual([]);
    const t = tailscale();
    expect(await pushTailscale(env as never, new Date(), "", t.send)).toEqual({ set: 0, elsewhere: 0, failed: 0 });
    expect(t.tokens()).toBe(0);
  });

  it("sets each machine's score on its node, on the tailnet that has it, and renews only what is due", async () => {
    const ok = await enrolled("ok@domain.com", "Dev");
    const bad = await enrolled("bad@domain.com", "Dev");
    const far = await enrolled("far@domain.com", "Dev");
    const none = await enrolled("none@domain.com", "Dev");
    await post(report(host("nodeAok1"), [result("firewall", "pass")]), { token: ok.token });
    await post(report(host("nodeBbad1"), [result("firewall", "fail", { severity: "high" })]), { token: bad.token });
    await post(report(host("nodeZfar1"), [result("firewall", "pass")]), { token: far.token });
    await post(report({}, [result("firewall", "pass")]), { token: none.token }); // no Tailscale on it
    await post(report(host("../../x"), [result("firewall", "pass")]), { token: none.token }); // not a node ID: ignored

    const now = new Date();
    const t = tailscale();
    expect(await pushTailscale(E as never, now, "", t.send)).toEqual({ set: 2, elsewhere: 1, failed: 0 });
    expect(t.tokens()).toBe(2); // one token per tailnet, not per node
    const by = Object.fromEntries(t.sets.map((s) => [s.node, s]));
    expect(by.nodeAok1).toMatchObject({ tailnet: "A", value: 100 });
    expect(by.nodeBbad1).toMatchObject({ tailnet: "B", value: 70 }); // failing, within the grace period
    expect(Date.parse(by.nodeAok1.expiry) - now.getTime()).toBe(3 * 3600_000);
    expect(Object.keys(by)).toHaveLength(2);

    // Nothing changed and nothing is old: nothing is sent.
    const again = tailscale();
    expect(await pushTailscale(E as never, new Date(now.getTime() + 10 * 60_000), "", again.send)).toEqual({ set: 0, elsewhere: 0, failed: 0 });
    expect(again.tokens()).toBe(0);

    // An hour on: renewed. A revoked machine: 0, at once when asked for it alone.
    const later = tailscale();
    expect((await pushTailscale(E as never, new Date(now.getTime() + 61 * 60_000), "", later.send)).set).toBe(2);
    await adminPost(`/admin/machine/${ok.install_id}/revoke`);
    const one = tailscale();
    expect(await pushTailscale(E as never, new Date(now.getTime() + 62 * 60_000), ok.install_id, one.send)).toEqual({ set: 1, elsewhere: 0, failed: 0 });
    expect(one.sets).toMatchObject([{ node: "nodeAok1", value: 0 }]);
  });

  it("a tailnet that refuses: counted, and tried again next time", async () => {
    const m = await enrolled("err@domain.com", "Dev");
    await post(report(host("nodeAerr1"), [result("firewall", "pass")]), { token: m.token });
    const refuse = async (input: string) => (input.endsWith("/oauth/token") ? Response.json({ access_token: "t" }) : new Response("no", { status: 403 }));
    expect((await pushTailscale(E as never, new Date(), m.install_id, refuse)).failed).toBe(1);
    const t = tailscale();
    expect((await pushTailscale(E as never, new Date(), m.install_id, t.send)).set).toBe(1);
  });
});
