// Phase 3C.4 Part E: experimental DNSid binding client adapter (TypeScript).
//
// Uses the pinned upstream Poppy signing utilities WITHOUT modification
// (kit/company/validate/jose.ts, mounted read-only at /up). Adds only:
//   - the declaration  "profiles.example/dnsid-binding";v="1", on every request
//     of an extension Session (ordinary and restricted alike);
//   - on restricted requests only, one DNSid-Binding header carrying the compact binding JWS, obtained
//     from the narrow binding service over its Unix socket (IssueBinding);
//   - the digest claim https://profiles.example/claims/dnsid-binding-sha256 =
//     base64url(SHA-256(exact compact JWS)) in the Session JWT signed by S.
//
// The adapter never sees D's private key (it is mounted only into the binding
// service). Callers cannot pass `extra`: the only extra claim is the digest,
// built here, and the signed result is checked so no native claim was changed.
import {
    b64url,
    decodeJwt,
    generateKey,
    htuOf,
    importPrivateJwk,
    importRsaPrivateJwk,
    nowSeconds,
    randomId,
    signDelegation,
    signSessionJwt,
    thumbprint,
    type EcPrivateJwk,
    type RsaKey,
    type RsaPrivateJwk,
    type SigningKey,
} from "/up/kit/company/validate/jose.ts";
import { createHash, createPrivateKey } from "node:crypto";
import net from "node:net";

export const EXTENSION = "profiles.example/dnsid-binding";
export const DECLARATION = '"profiles.example/dnsid-binding";v="1"';
export const DIGEST_CLAIM = "https://profiles.example/claims/dnsid-binding-sha256";
// Every claim the native Session JWT may carry (spec 5.2): never overwritten.
export const NATIVE_CLAIMS = ["iss", "aud", "sid", "sub", "agent_id", "htm", "htu", "iat", "jti", "ath"] as const;
const COMPACT = /^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const DIGEST = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/;

if ((NATIVE_CLAIMS as readonly string[]).includes(DIGEST_CLAIM)) throw new Error("digest claim collides with a native claim");

/** base64url(SHA-256) of the exact ASCII bytes of the compact JWS (WIRE §6). */
export function bindingDigest(compact: string): string {
    if (!COMPACT.test(compact)) throw new Error("not a compact JWS");
    return createHash("sha256").update(Buffer.from(compact, "ascii")).digest("base64url");
}

/** Load a PKCS#8 PEM fixture key as an upstream signing key (ES256 or PS384). */
export async function loadRootKey(pem: string, kid: string): Promise<SigningKey | RsaKey> {
    const jwk = createPrivateKey(pem).export({ format: "jwk" }) as Record<string, string>;
    if (jwk.kty === "EC") return importPrivateJwk({ ...(jwk as unknown as EcPrivateJwk), kid });
    const rsa = await importRsaPrivateJwk(jwk as unknown as RsaPrivateJwk);
    return { privateKey: rsa.privateKey, publicJwk: { ...rsa.publicJwk, kid } };
}

/**
 * The only valid reply shapes: exactly one of `binding` (string) or `error`
 * (string), and no other member. Anything else is null (B-07).
 */
function validReply(r: unknown): { binding?: string; error?: string } | null {
    if (typeof r !== "object" || r === null || Array.isArray(r)) return null;
    const o = r as Record<string, unknown>;
    const keys = Object.keys(o);
    if (keys.length !== 1 || (keys[0] !== "binding" && keys[0] !== "error")) return null;
    if (typeof o[keys[0]] !== "string") return null;
    return keys[0] === "binding" ? { binding: o.binding as string } : { error: o.error as string };
}

/** IssueBinding over the binding service socket: 4-byte big-endian length + JSON. */
export function issueBinding(socketPath: string, req: { aud: string; clientId: string; signerThumbprint: string }, raw?: Buffer): Promise<{ binding?: string; error?: string; closed?: boolean }> {
    const body = raw ?? Buffer.from(JSON.stringify({ op: "IssueBinding", aud: req.aud, client_id: req.clientId, signer_thumbprint: req.signerThumbprint }));
    return new Promise((resolve, reject) => {
        const s = net.connect({ path: socketPath });
        const chunks: Buffer[] = [];
        s.setTimeout(5000, () => { s.destroy(); reject(new Error("binding service timeout")); });
        s.on("connect", () => {
            const len = Buffer.alloc(4);
            len.writeUInt32BE(body.length);
            s.write(Buffer.concat([len, body]));
        });
        s.on("data", (d) => chunks.push(d));
        s.on("error", reject);
        s.on("close", () => {
            const all = Buffer.concat(chunks);
            if (all.length < 4) return resolve({ closed: true });
            const n = all.readUInt32BE(0);
            if (n > 65536 || all.length < 4 + n) return reject(new Error("bad response framing"));
            // B-07: a malformed reply rejects the Promise; it never throws out of
            // this event callback (which would terminate the process).
            let parsed: unknown;
            try {
                parsed = JSON.parse(all.subarray(4, 4 + n).toString("utf8"));
            } catch {
                return reject(new Error("binding service returned malformed JSON"));
            }
            const r = validReply(parsed);
            if (r === null) return reject(new Error("binding service returned an invalid response"));
            if (r.binding !== undefined && !COMPACT.test(r.binding)) return reject(new Error("binding service returned a non-compact value"));
            resolve(r);
        });
    });
}

export type SessionOptions = {
    key: SigningKey; // S
    delegation: string;
    iss: string;
    aud: string;
    sid: string;
    sub: string;
    method: string;
    url: string;
    digest: string;
};
const SESSION_OPTION_KEYS = new Set(["key", "delegation", "iss", "aud", "sid", "sub", "method", "url", "digest"]);

/**
 * A native Session JWT signed by S with exactly one additional claim, the
 * binding digest. There is no caller `extra`; unexpected options are refused
 * before signing, and the signed payload is checked afterwards.
 */
export async function sessionJwtWithDigest(o: SessionOptions): Promise<string> {
    for (const k of Object.keys(o)) if (!SESSION_OPTION_KEYS.has(k)) throw new Error(`option not permitted: ${k}`);
    if (!DIGEST.test(o.digest)) throw new Error("digest is not a canonical 43-character base64url SHA-256");
    const iat = nowSeconds();
    const jwt = await signSessionJwt({
        key: o.key, delegation: o.delegation, iss: o.iss, aud: o.aud, sid: o.sid, sub: o.sub,
        method: o.method, url: o.url, iat, extra: { [DIGEST_CLAIM]: o.digest },
    });
    const p = decodeJwt(jwt).payload as Record<string, unknown>;
    const want: Record<string, unknown> = { iss: o.iss, aud: o.aud, sid: o.sid, sub: o.sub, htm: o.method.toUpperCase(), htu: htuOf(o.url), iat };
    for (const [k, v] of Object.entries(want)) if (p[k] !== v) throw new Error(`native claim ${k} changed`);
    const keys = Object.keys(p).sort().join(",");
    if (keys !== ["aud", "htm", "htu", "iat", "iss", "jti", "sid", "sub", DIGEST_CLAIM].sort().join(",")) throw new Error(`unexpected claim set ${keys}`);
    if (p[DIGEST_CLAIM] !== o.digest) throw new Error("digest claim not as built");
    return jwt;
}

/**
 * `extension`: the Session uses the experimental extension, so every request
 * in it carries the same declaration (spec L404-411: the same values on every
 * request in a Session). A native-only Session (`extension: false`) never
 * declares and cannot make restricted requests (B-04).
 */
export type Session = { s: SigningKey; delegation: string; sid: string; sub: string; root: SigningKey | RsaKey; extension: boolean };

export class Adapter {
    readonly cfg: { socketPath: string; clientId: string; audience: string; origin: string };
    constructor(cfg: { socketPath: string; clientId: string; audience: string; origin: string }) {
        this.cfg = cfg;
    }

    /**
     * A new signed-out Session: fresh S (non-extractable), delegation by root.
     * By default the Session uses the extension; pass { extension: false } for
     * a native-only Session.
     */
    async newSession(root: SigningKey | RsaKey, opts: { extension?: boolean } = {}): Promise<Session> {
        const s = await generateKey(false);
        const delegation = await signDelegation({ root, delegated: s.publicJwk, iss: this.cfg.clientId });
        return { s, delegation, sid: randomId(16), sub: "usr_" + randomId(8), root, extension: opts.extension ?? true };
    }

    /** Binding endorsing ES256 delegation signer `endorse` (default: the Session's root). */
    async binding(endorse: SigningKey): Promise<string> {
        if (endorse.publicJwk.kty !== "EC") throw new Error("experimental v1 endorses ES256 delegation signers only");
        const r = await issueBinding(this.cfg.socketPath, { aud: this.cfg.audience, clientId: this.cfg.clientId, signerThumbprint: await thumbprint(endorse.publicJwk) });
        if (!r.binding) throw new Error("binding service refused: " + (r.error ?? "closed"));
        return r.binding;
    }

    /** Headers for one restricted-route request. */
    async restrictedHeaders(sess: Session, method: string, url: string, binding: string): Promise<Record<string, string>> {
        if (!sess.extension) throw new Error("native-only Session: start a new Session to use the extension");
        const jwt = await sessionJwtWithDigest({
            key: sess.s, delegation: sess.delegation, iss: this.cfg.clientId, aud: this.cfg.audience,
            sid: sess.sid, sub: sess.sub, method, url, digest: bindingDigest(binding),
        });
        return { "Poppy-Session": jwt, "Poppy-Version": "1.0", "Poppy-Extensions": DECLARATION, "DNSid-Binding": binding };
    }

    /**
     * Headers for an ordinary-route request: a native Session JWT (no binding,
     * no digest). In an extension Session it also carries the declaration, so
     * the declaration is the same on every request of the Session (B-04).
     */
    async ordinaryHeaders(sess: Session, method: string, url: string): Promise<Record<string, string>> {
        const jwt = await signSessionJwt({ key: sess.s, delegation: sess.delegation, iss: this.cfg.clientId, aud: this.cfg.audience, sid: sess.sid, sub: sess.sub, method, url });
        const h: Record<string, string> = { "Poppy-Session": jwt, "Poppy-Version": "1.0" };
        if (sess.extension) h["Poppy-Extensions"] = DECLARATION;
        return h;
    }
}

export { b64url, thumbprint };
