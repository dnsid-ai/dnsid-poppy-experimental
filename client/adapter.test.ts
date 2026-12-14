// Offline unit tests for the experimental binding adapter (node:test; no network).
// Run: node --test /client/adapter.test.ts   (upstream mounted at /up, read-only)
import { test } from "node:test";
import assert from "node:assert/strict";
import net from "node:net";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { decodeJwt, generateKey, sha256, signSessionJwt, thumbprint } from "/up/kit/company/validate/jose.ts";
import { Adapter, DECLARATION, DIGEST_CLAIM, bindingDigest, issueBinding, sessionJwtWithDigest } from "./adapter.ts";

const AUD = "https://shop.p3.test";
const CLIENT = "https://agent.p3.test/main/agent.json";
// SYNTHETIC TEST DATA: FAKE is intentionally fabricated. It is NOT a real credential, token or
// key. It is a syntactically valid compact JWS placeholder (header {"alg":"EdDSA"}, a .test
// payload, and a signature of constant "A" characters) that verifies under no key. It stands
// in for the binding service's reply in these offline tests. Secret scanners may flag it.
const FAKE = "eyJhbGciOiJFZERTQSJ9.eyJkbnNpZCI6InAzYy1zeXMudGVzdCJ9." + "A".repeat(86);

function fakeService(reply: (req: any) => any): Promise<{ path: string; seen: any[]; close: () => void }> {
    const dir = mkdtempSync(join(tmpdir(), "p3bs-"));
    const path = join(dir, "bind.sock");
    const seen: any[] = [];
    const srv = net.createServer((c) => {
        let buf = Buffer.alloc(0);
        c.on("data", (d) => {
            buf = Buffer.concat([buf, d]);
            if (buf.length >= 4 && buf.length >= 4 + buf.readUInt32BE(0)) {
                const req = JSON.parse(buf.subarray(4, 4 + buf.readUInt32BE(0)).toString());
                seen.push(req);
                const out = Buffer.from(JSON.stringify(reply(req)));
                const l = Buffer.alloc(4);
                l.writeUInt32BE(out.length);
                c.end(Buffer.concat([l, out]));
            }
        });
    });
    return new Promise((res) => srv.listen(path, () => res({ path, seen, close: () => { srv.close(); rmSync(dir, { recursive: true, force: true }); } })));
}

test("digest is base64url SHA-256 of the exact compact bytes (matches upstream sha256)", async () => {
    assert.equal(bindingDigest(FAKE), await sha256(FAKE));
    assert.match(bindingDigest(FAKE), /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/);
    assert.throws(() => bindingDigest(FAKE + "="));
    assert.throws(() => bindingDigest(" " + FAKE));
});

test("Session JWT: native claims intact, exactly one extra claim (the digest)", async () => {
    const s = await generateKey(false);
    const jwt = await sessionJwtWithDigest({ key: s, delegation: "x.y.z", iss: CLIENT, aud: AUD, sid: "sid1", sub: "usr_1", method: "get", url: AUD + "/api/restricted?q=1", digest: bindingDigest(FAKE) });
    const { header, payload } = decodeJwt(jwt) as any;
    assert.equal(header.typ, "poppy-session+jwt");
    assert.equal(header.kid, await thumbprint(s.publicJwk));
    assert.equal(payload.iss, CLIENT);
    assert.equal(payload.aud, AUD);
    assert.equal(payload.htm, "GET");
    assert.equal(payload.htu, AUD + "/api/restricted");
    assert.equal(payload[DIGEST_CLAIM], bindingDigest(FAKE));
    assert.deepEqual(Object.keys(payload).sort(), ["aud", "htm", "htu", "iat", "iss", "jti", "sid", "sub", DIGEST_CLAIM].sort());
    // exactly one occurrence of the claim name in the encoded payload
    const raw = Buffer.from(jwt.split(".")[1], "base64url").toString();
    assert.equal(raw.split(JSON.stringify(DIGEST_CLAIM)).length - 1, 1);
});

test("no caller extra: unexpected options are refused before signing", async () => {
    const s = await generateKey(false);
    const base = { key: s, delegation: "x.y.z", iss: CLIENT, aud: AUD, sid: "sid1", sub: "usr_1", method: "GET", url: AUD + "/api/restricted", digest: bindingDigest(FAKE) };
    await assert.rejects(sessionJwtWithDigest({ ...base, extra: { aud: "https://evil.example" } } as any), /option not permitted: extra/);
    await assert.rejects(sessionJwtWithDigest({ ...base, iat: 1 } as any), /option not permitted: iat/);
    await assert.rejects(sessionJwtWithDigest({ ...base, digest: bindingDigest(FAKE) + "=" }), /canonical/);
    await assert.rejects(sessionJwtWithDigest({ ...base, digest: bindingDigest(FAKE).slice(0, 42) + "B" }), /canonical/);
});

test("X17 context: upstream extra CAN overwrite native claims; the adapter source never passes caller extra", async () => {
    const s = await generateKey(false);
    const evil = await signSessionJwt({ key: s, delegation: null, iss: CLIENT, aud: AUD, sid: "a", sub: "b", method: "GET", url: AUD + "/", extra: { aud: "https://evil.example" } });
    assert.equal((decodeJwt(evil).payload as any).aud, "https://evil.example"); // the risk exists upstream
    const src = readFileSync(new URL("./adapter.ts", import.meta.url), "utf8");
    const uses = src.match(/extra:/g) ?? [];
    assert.equal(uses.length, 1, "exactly one extra: use (the digest)");
    assert.match(src, /extra: \{ \[DIGEST_CLAIM\]: o\.digest \}/);
});

test("IssueBinding framing and request members; refusal surfaces as an error", async () => {
    const svc = await fakeService((r) => (r.signer_thumbprint === "ok" ? { binding: FAKE } : { error: "refused" }));
    try {
        const r = await issueBinding(svc.path, { aud: AUD, clientId: CLIENT, signerThumbprint: "ok" });
        assert.equal(r.binding, FAKE);
        assert.deepEqual(Object.keys(svc.seen[0]).sort(), ["aud", "client_id", "op", "signer_thumbprint"]);
        assert.equal(svc.seen[0].op, "IssueBinding");
        const a = new Adapter({ socketPath: svc.path, clientId: CLIENT, audience: AUD, origin: AUD });
        const root = await generateKey(false);
        await assert.rejects(a.binding(root), /refused/); // thumbprint is not "ok"
        assert.equal(svc.seen[1].signer_thumbprint, await thumbprint(root.publicJwk)); // derived, not caller-chosen
    } finally {
        svc.close();
    }
});

test("restricted headers: declaration, exactly one DNSid-Binding, digest bound to it", async () => {
    const a = new Adapter({ socketPath: "/nonexistent", clientId: CLIENT, audience: AUD, origin: AUD });
    const root = await generateKey(false);
    const sess = await a.newSession(root);
    const h = await a.restrictedHeaders(sess, "GET", AUD + "/api/restricted-local", FAKE);
    assert.deepEqual(Object.keys(h).sort(), ["DNSid-Binding", "Poppy-Extensions", "Poppy-Session", "Poppy-Version"]);
    assert.equal(h["Poppy-Extensions"], DECLARATION);
    assert.equal(h["DNSid-Binding"], FAKE);
    assert.equal((decodeJwt(h["Poppy-Session"]).payload as any)[DIGEST_CLAIM], bindingDigest(FAKE));
    const d = decodeJwt(sess.delegation) as any;
    assert.equal(d.header.alg, "ES256");
    assert.equal(d.payload.iss, CLIENT);
});

test("key isolation: the adapter has no path to D's key", () => {
    const src = readFileSync(new URL("./adapter.ts", import.meta.url), "utf8");
    for (const bad of ["private.jwk", "d_key", "readFileSync", "dnsid-local", "KeyProvider"]) assert.ok(!src.includes(bad), `adapter source mentions ${bad}`);
    for (const k of Object.keys(process.env)) assert.ok(!/D_KEY|DNSID_API_KEY/.test(k), `env ${k}`);
});

// ---- One declaration for every request of an extension Session ----

test("extension Session sends the same declaration on ordinary and restricted requests; ordinary carries no binding", async () => {
    const a = new Adapter({ socketPath: "/nonexistent", clientId: CLIENT, audience: AUD, origin: AUD });
    const sess = await a.newSession(await generateKey(false));
    assert.equal(sess.extension, true); // default
    const o1 = await a.ordinaryHeaders(sess, "GET", AUD + "/api/ordinary");
    const r = await a.restrictedHeaders(sess, "GET", AUD + "/api/restricted-local", FAKE);
    const o2 = await a.ordinaryHeaders(sess, "GET", AUD + "/api/ordinary");
    assert.deepEqual(Object.keys(o1).sort(), ["Poppy-Extensions", "Poppy-Session", "Poppy-Version"]);
    for (const h of [o1, r, o2]) assert.equal(h["Poppy-Extensions"], DECLARATION); // identical value
    assert.equal(o1["DNSid-Binding"], undefined);
    assert.equal((decodeJwt(o1["Poppy-Session"]).payload as any)[DIGEST_CLAIM], undefined); // no digest on ordinary
    assert.equal(r["DNSid-Binding"], FAKE); // restricted headers unchanged
});

test("native-only Session never declares and refuses restricted requests before signing", async () => {
    const a = new Adapter({ socketPath: "/nonexistent", clientId: CLIENT, audience: AUD, origin: AUD });
    const sess = await a.newSession(await generateKey(false), { extension: false });
    const o = await a.ordinaryHeaders(sess, "GET", AUD + "/api/ordinary");
    assert.deepEqual(Object.keys(o).sort(), ["Poppy-Session", "Poppy-Version"]);
    await assert.rejects(a.restrictedHeaders(sess, "GET", AUD + "/api/restricted-local", FAKE), /native-only Session/);
});

// ---- Malformed binding-service replies reject; they never crash ----

function rawService(body: Buffer | null): Promise<{ path: string; close: () => void }> {
    const dir = mkdtempSync(join(tmpdir(), "p3bs-raw-"));
    const path = join(dir, "bind.sock");
    const srv = net.createServer((c) => {
        c.once("data", () => {
            if (body === null) return void c.end(Buffer.from([0, 0])); // short frame
            const l = Buffer.alloc(4);
            l.writeUInt32BE(body.length);
            c.end(Buffer.concat([l, body]));
        });
    });
    return new Promise((res) => srv.listen(path, () => res({ path, close: () => { srv.close(); rmSync(dir, { recursive: true, force: true }); } })));
}

const REQ = { aud: AUD, clientId: CLIENT, signerThumbprint: "x" };

test("malformed or invalid replies reject the Promise (process keeps running)", async () => {
    const cases: [string, string, RegExp][] = [
        ["reply-1 invalid JSON", "{not json", /malformed JSON/],
        ["reply-2 empty body", "", /malformed JSON/],
        ["reply-3 null", "null", /invalid response/],
        ["reply-4a string", '"x"', /invalid response/],
        ["reply-4b array", "[]", /invalid response/],
        ["reply-5a error not a string", '{"error":5}', /invalid response/],
        ["reply-5b binding not a string", '{"binding":123}', /invalid response/],
        ["reply-5c unexpected member", `{"binding":"${FAKE}","key":"x"}`, /invalid response/],
        ["reply-5d empty object", "{}", /invalid response/],
        ["reply-6 binding and error together", `{"binding":"${FAKE}","error":"x"}`, /invalid response/],
        ["non-compact binding", '{"binding":"not-a-jws"}', /non-compact/],
    ];
    for (const [id, body, want] of cases) {
        const svc = await rawService(Buffer.from(body));
        try {
            await assert.rejects(issueBinding(svc.path, REQ), want, id);
        } finally {
            svc.close();
        }
    }
});

test("valid replies, refusals and framing behave as before", async () => {
    let svc = await rawService(Buffer.from(JSON.stringify({ binding: FAKE })));
    try { assert.deepEqual(await issueBinding(svc.path, REQ), { binding: FAKE }); } finally { svc.close(); }
    svc = await rawService(Buffer.from(JSON.stringify({ error: "refused" })));
    try { assert.deepEqual(await issueBinding(svc.path, REQ), { error: "refused" }); } finally { svc.close(); }
    svc = await rawService(null);
    try { assert.deepEqual(await issueBinding(svc.path, REQ), { closed: true }); } finally { svc.close(); }
    svc = await rawService(Buffer.alloc(70000, 0x20)); // > 64 KiB frame
    try { await assert.rejects(issueBinding(svc.path, REQ), /bad response framing/); } finally { svc.close(); }
});
