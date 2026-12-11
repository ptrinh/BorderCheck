// Tailscale device posture. A machine that runs Tailscale reports its node ID
// (host.tailscale_node); this sets the machine's score, the same one
// Cloudflare is given (posture.ts), as the custom device posture attribute
// custom:bordercheckScore on that node. The tailnet's access rules can then
// require it:
//
//   "postures": { "posture:bordercheck": ["custom:bordercheckScore >= 60"] },
//   … "srcPosture": ["posture:bordercheck"] on the rules that should need it.
//
// So what Tailscale carries (SSH, databases, anything) is closed to a machine
// that is not enrolled, fails, shows signs of compromise, went silent or was
// revoked, as an application behind Cloudflare Access is.
//
// The attribute is set with an expiry and renewed by the hourly job, and at
// once when the machine reports. If the portal stops, or the machine is
// deleted from it, the attribute runs out and the posture no longer matches:
// it fails closed. A node without the attribute never matches.
//
// Secret TAILSCALE_OAUTH: one OAuth client secret per tailnet
// ("tskey-client-<id>-<secret>", comma separated), each with the scope
// devices:posture_attributes (write). Unset: nothing is done. A node is tried
// on each tailnet in turn; one that is on none of them is left alone.

import type { Env } from "./env";
import { CANDIDATE_SELECT, type Candidate, postureScore } from "./posture";

export const TAILSCALE_ATTRIBUTE = "custom:bordercheckScore";
const API = "https://api.tailscale.com/api/v2";
const TTL = 3 * 3600_000; // the attribute's life: three missed hourly renewals end it
const RENEW = 50 * 60_000; // renew what was set longer ago than this
const MAX_PER_RUN = 40; // a Worker's subrequest budget
const ELSEWHERE = -1;

type Send = (input: string, init?: RequestInit) => Promise<Response>;

interface Client {
  id: string;
  secret: string;
}

export function tailscaleClients(env: Env): Client[] {
  return (env.TAILSCALE_OAUTH ?? "")
    .split(",")
    .map((s) => s.trim())
    .map((secret) => ({ secret, id: /^tskey-client-([A-Za-z0-9]+)-[A-Za-z0-9]+$/.exec(secret)?.[1] ?? "" }))
    .filter((c) => c.id);
}

async function tokenOf(c: Client, send: Send): Promise<string> {
  const res = await send(`${API}/oauth/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ client_id: c.id, client_secret: c.secret, grant_type: "client_credentials" }).toString(),
  });
  if (!res.ok) throw new Error(`tailscale token for client ${c.id}: ${res.status}`);
  const t = ((await res.json()) as { access_token?: unknown }).access_token;
  if (typeof t !== "string" || !t) throw new Error(`tailscale token for client ${c.id}: no access_token`);
  return t;
}

interface Row extends Candidate {
  tailscale_node: string;
  tailscale_score: number | null;
  tailscale_pushed_at: string | null;
}

// pushTailscale sets the attribute on the nodes that are due: the score
// changed, the last one set is old, or never set. `only`: that install, now
// (it just reported). Returns counts; a tailnet that cannot be reached is an
// error for the caller to log, and what was not set is tried again next time.
export async function pushTailscale(env: Env, now: Date, only = "", send: Send = fetch): Promise<{ set: number; elsewhere: number; failed: number }> {
  const out = { set: 0, elsewhere: 0, failed: 0 };
  const clients = tailscaleClients(env);
  if (!clients.length) return out;
  const rows = (
    await env.DB.prepare(
      `SELECT c.*, m2.tailscale_node, m2.tailscale_score, m2.tailscale_pushed_at
       FROM (${CANDIDATE_SELECT}) c JOIN machines m2 ON m2.install_id = c.install_id
       WHERE m2.tailscale_node IS NOT NULL AND (?1 = '' OR c.install_id = ?1)
       ORDER BY m2.tailscale_pushed_at IS NOT NULL, m2.tailscale_pushed_at`,
    ).bind(only).all<Row>()
  ).results;
  const renewBefore = new Date(now.getTime() - RENEW).toISOString();
  const due = rows
    .map((r) => ({ r, score: postureScore(r, env, now) }))
    // ELSEWHERE: the node was on none of the tailnets last time; asked again only when that is old.
    .filter(({ r, score }) => !!only || !r.tailscale_pushed_at || r.tailscale_pushed_at < renewBefore || (r.tailscale_score !== ELSEWHERE && r.tailscale_score !== score))
    .slice(0, MAX_PER_RUN);
  if (!due.length) return out;

  const tokens = new Map<string, string>();
  const expiry = new Date(now.getTime() + TTL).toISOString();
  const done: D1PreparedStatement[] = [];
  const mark = env.DB.prepare("UPDATE machines SET tailscale_score = ?2, tailscale_pushed_at = ?3 WHERE install_id = ?1");
  for (const { r, score } of due) {
    let status = 404;
    for (const c of clients) {
      if (!tokens.has(c.id)) tokens.set(c.id, await tokenOf(c, send));
      const res = await send(`${API}/device/${r.tailscale_node}/attributes/${TAILSCALE_ATTRIBUTE}`, {
        method: "POST",
        headers: { authorization: `Bearer ${tokens.get(c.id)}`, "content-type": "application/json" },
        body: JSON.stringify({ value: score, expiry }),
      });
      status = res.status;
      if (status !== 404) break; // 404: the node is not on this tailnet
    }
    if (status >= 200 && status < 300) {
      out.set++;
      done.push(mark.bind(r.install_id, score, now.toISOString()));
    } else if (status === 404) {
      out.elsewhere++; // on a tailnet this portal has no client for: asked again when it is next due
      done.push(mark.bind(r.install_id, ELSEWHERE, now.toISOString()));
    } else {
      out.failed++;
      console.error(`tailscale: node of ${r.install_id}: ${status}`);
    }
  }
  if (done.length) await env.DB.batch(done);
  return out;
}
