// Run by "bordercheck warp-key" (macOS), as root inside the person's login
// session. In the System keychain, for the private key of each certificate
// issued by Cloudflare and named like a device ID: every application may use
// the key (sign, decrypt…), so browsers stop asking for an administrator's
// password, and only the Cloudflare One client may export it, so no other
// program can copy this computer's identity elsewhere. It also repairs a key
// left open for export by "Allow all applications to access this item" in
// Keychain Access or by warp-key before v0.5.28. Nothing else is touched.
// Prints "keys N changed M", after "error: …" if any.
ObjC.import('Foundation'); ObjC.import('Security');
ObjC.bindFunction('SecKeychainItemCopyAccess', ['int', ['id', 'id*']]);
ObjC.bindFunction('SecKeychainItemSetAccess', ['int', ['id', 'id']]);
ObjC.bindFunction('SecAccessCopyACLList', ['int', ['id', 'id*']]);
ObjC.bindFunction('SecACLCopyAuthorizations', ['id', ['id']]);
ObjC.bindFunction('SecACLUpdateAuthorizations', ['int', ['id', 'id']]);
ObjC.bindFunction('SecACLCopyContents', ['int', ['id', 'id*', 'id*', 'unsigned short*']]);
ObjC.bindFunction('SecACLSetContents', ['int', ['id', 'id', 'id', 'unsigned short']]);
ObjC.bindFunction('SecACLCreateWithSimpleContents', ['int', ['id', 'id', 'id', 'unsigned short', 'id*']]);
ObjC.bindFunction('SecTrustedApplicationCreateFromPath', ['int', ['char *', 'id*']]);
const CLIENTS = ['/Applications/Cloudflare WARP.app/Contents/Resources/CloudflareWARP', '/Applications/Cloudflare One Client.app/Contents/Resources/CloudflareWARP'];
// client: the Cloudflare One client as the one trusted application; none found:
// no application at all, so macOS asks an administrator before any export.
function client() {
  const list = $.NSMutableArray.alloc.init;
  for (const p of CLIENTS) { const app = Ref(); if ($.SecTrustedApplicationCreateFromPath(p, app) === 0) { list.addObject(app[0]); break; } }
  return list;
}
function run() {
  const u = (c) => ObjC.unwrap(ObjC.castRefToObject(c));
  const d = {}; d[u($.kSecClass)] = u($.kSecClassIdentity); d[u($.kSecMatchLimit)] = u($.kSecMatchLimitAll); d[u($.kSecReturnRef)] = true;
  const out = Ref();
  let s = $.SecItemCopyMatching($(d), out);
  if (s !== 0) return 'error: identities ' + s;
  const ids = ObjC.castRefToObject(out[0]);
  let found = 0, changed = 0; const errs = [];
  const isExport = (a) => /Export/.test(a);
  for (let i = 0; i < ids.count; i++) {
    const id = ids.objectAtIndex(i); const cert = Ref();
    if ($.SecIdentityCopyCertificate(id, cert) !== 0) continue;
    const name = u($.SecCertificateCopySubjectSummary(cert[0]));
    if (!/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/.test(name)) continue;
    const issuer = ObjC.unwrap($.NSString.alloc.initWithDataEncoding(ObjC.castRefToObject($.SecCertificateCopyNormalizedIssuerSequence(cert[0])), $.NSISOLatin1StringEncoding)) || '';
    if (issuer.indexOf('CLOUDFLARE') < 0) continue;
    const key = Ref();
    if ($.SecIdentityCopyPrivateKey(id, key) !== 0) continue;
    const k = ObjC.castRefToObject(key[0]); const access = Ref(), list = Ref();
    if ($.SecKeychainItemCopyAccess(k, access) !== 0 || $.SecAccessCopyACLList(access[0], list) !== 0) continue;
    found++;
    let touch = false;
    for (let j = 0; j < list[0].count; j++) {
      const acl = list[0].objectAtIndex(j);
      const auths = ObjC.deepUnwrap($.SecACLCopyAuthorizations(acl)) || [];
      const hasSign = auths.indexOf('ACLAuthorizationSign') >= 0, hasExport = auths.some(isExport);
      if (!hasSign && !hasExport) continue;
      const apps = Ref(), desc = Ref(), prompt = Ref();
      if ($.SecACLCopyContents(acl, apps, desc, prompt) !== 0) continue;
      const any = !(apps[0] && apps[0].count !== undefined);
      if (hasSign && hasExport) {
        // One entry for both: give use (sign, decrypt…) to any application in an
        // entry of its own, and leave export in this one, for the client only.
        const use = Ref();
        s = $.SecACLCreateWithSimpleContents(access[0], $(), desc[0], prompt[0], use);
        if (s === 0) s = $.SecACLUpdateAuthorizations(use[0], $(auths.filter((a) => !isExport(a))));
        if (s !== 0) { errs.push('use ' + s); continue; }
        const keep = any ? client() : apps[0];
        s = $.SecACLSetContents(acl, keep, desc[0], prompt[0]);
        if (s === 0) s = $.SecACLUpdateAuthorizations(acl, $(auths.filter(isExport)));
        if (s !== 0) { errs.push('export ' + s); continue; }
        touch = true;
      } else if (hasSign && !any) {
        s = $.SecACLSetContents(acl, $(), desc[0], prompt[0]);
        if (s !== 0) { errs.push('acl ' + s); continue; }
        touch = true;
      } else if (hasExport && any) {
        // Export on its own, open to every application: back to the client only.
        s = $.SecACLSetContents(acl, client(), desc[0], prompt[0]);
        if (s !== 0) { errs.push('export ' + s); continue; }
        touch = true;
      }
    }
    if (touch) { s = $.SecKeychainItemSetAccess(k, access[0]); if (s === 0) changed++; else errs.push('save ' + s); }
  }
  return (errs.length ? 'error: ' + errs.join(', ') + '; ' : '') + 'keys ' + found + ' changed ' + changed;
}
