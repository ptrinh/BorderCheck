// BorderCheck diagnosis relay. Deployed on a Cloudflare account other than
// the portal's, on a hostname that is in its zone's mTLS hosts: there the
// edge verifies that organisation's device certificates. It passes what the
// edge said (request.cf.tlsClientAuth) to the portal's /blocked, signed with
// the secret both hold, and returns the portal's page. See src/blocked.ts.
//
// Vars: PORTAL (the portal's origin, not behind this hostname), ACCOUNT (this
// account's ID, 32 hex). Secret: RELAY_SECRET (the portal's BLOCKED_RELAY_SECRET).

const LANGS = ["en", "zh", "vi"];
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

export default {
  async fetch(req, env) {
    const url = new URL(req.url);

    // The page's language switcher posts here: the portal's own /lang refuses
    // a form from another origin, so the cookie is set on this hostname.
    if (url.pathname === "/lang" && req.method === "POST") {
      // A page with "referrer-policy: no-referrer" posts with "Origin: null": then the browser's own word counts.
      const origin = req.headers.get("origin");
      const same = origin && origin !== "null" ? origin === url.origin : req.headers.get("sec-fetch-site") === "same-origin";
      if (!same) return new Response("cross-site request refused", { status: 403 });
      const lang = (await req.formData()).get("lang");
      if (!LANGS.includes(lang)) return new Response("unknown language", { status: 400 });
      return new Response(null, {
        status: 303,
        headers: { location: "/blocked", "set-cookie": `bc_lang=${lang}; Path=/; Max-Age=31536000; Secure; HttpOnly; SameSite=Lax` },
      });
    }
    if (url.pathname === "/favicon.svg" || url.pathname === "/favicon.ico") return fetch(`${env.PORTAL}${url.pathname}`);
    if (url.pathname !== "/blocked") return Response.redirect(`${url.origin}/blocked`, 302);
    if (req.method !== "GET" && req.method !== "HEAD") return new Response("method not allowed", { status: 405, headers: { allow: "GET, HEAD" } });

    const t = req.cf?.tlsClientAuth ?? {};
    const body = JSON.stringify({
      a: env.ACCOUNT,
      h: url.hostname,
      t: Date.now(),
      tls: { certPresented: t.certPresented ?? "", certVerified: t.certVerified ?? "", certSubjectDN: t.certSubjectDN ?? "" },
    });
    const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.RELAY_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const sig = hex(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body)));

    const to = new URL(`${env.PORTAL}/blocked`);
    for (const k of ["account_id", "kid"]) {
      const v = url.searchParams.get(k) ?? "";
      if (/^[0-9a-f]{32,64}$/.test(v)) to.searchParams.set(k, v);
    }
    const why = url.searchParams.get("why");
    if (why === "account" || why === "device") to.searchParams.set("why", why);
    const orig = url.searchParams.get("original_url") ?? "";
    if (orig.length <= 300) to.searchParams.set("original_url", orig);
    const headers = { "x-bordercheck-relay": body, "x-bordercheck-relay-sig": sig };
    for (const h of ["accept-language", "cookie", "user-agent"]) if (req.headers.get(h)) headers[h] = req.headers.get(h);
    const res = await fetch(to, { method: req.method, headers, redirect: "manual" });
    const out = new Headers(res.headers);
    out.delete("set-cookie");
    out.set("cache-control", "no-store");
    return new Response(res.body, { status: res.status, headers: out });
  },
};
