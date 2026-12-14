// Phase 3C.4: adversarial constructions for the live HTTPS acceptance run.
// None of these use D: an adversary has no access to the binding service's
// key, so "bindings" here are signed with the adversary's own Ed25519 key, and
// malformed Session JWTs are signed with the adversary's own delegated key S
// (raw JSON text, so duplicate members and overwrites can be expressed).
import { b64url, thumbprint, type EcPublicJwk, type SigningKey } from "/up/kit/company/validate/jose.ts";
import { createHash } from "node:crypto";

const enc = new TextEncoder();

export type EdKey = { privateKey: CryptoKey };

export async function adversaryEd25519(): Promise<EdKey> {
    const pair = (await crypto.subtle.generateKey({ name: "Ed25519" }, false, ["sign", "verify"])) as CryptoKeyPair;
    return { privateKey: pair.privateKey };
}

/** A compact JWS over arbitrary header/payload JSON text, Ed25519-signed by k. */
export async function edJws(k: EdKey, headerText: string, payloadText: string): Promise<string> {
    const input = `${b64url(headerText)}.${b64url(payloadText)}`;
    const sig = await crypto.subtle.sign({ name: "Ed25519" }, k.privateKey, enc.encode(input));
    return `${input}.${b64url(sig)}`;
}

/** An ES256 JWS over arbitrary JSON text, signed by S (WebCrypto r||s). */
export async function esJws(s: SigningKey, headerText: string, payloadText: string): Promise<string> {
    const input = `${b64url(headerText)}.${b64url(payloadText)}`;
    const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, s.privateKey, enc.encode(input));
    return `${input}.${b64url(sig)}`;
}

/** RFC 7638 thumbprint of an RSA public JWK {e,kty,n}. */
export function rsaThumbprint(jwk: { e: string; n: string }): string {
    return createHash("sha256").update(JSON.stringify({ e: jwk.e, kty: "RSA", n: jwk.n })).digest("base64url");
}

export const BINDING_TYP = "dnsid-poppy-binding+jwt";

export function bindingHeader(over: Record<string, unknown> = {}): Record<string, unknown> {
    return { alg: "EdDSA", typ: BINDING_TYP, kid: "adversary", ...over };
}

export function bindingPayload(base: { dnsid: string; clientId: string; signerTp: string; aud: string }, over: Record<string, unknown> = {}, drop: string[] = []): Record<string, unknown> {
    const now = Math.floor(Date.now() / 1000);
    const p: Record<string, unknown> = {
        dnsid: base.dnsid, poppy_client_id: base.clientId, poppy_delegation_signer_thumbprint: base.signerTp,
        aud: base.aud, iat: now, exp: now + 300, ...over,
    };
    for (const d of drop) delete p[d];
    return p;
}

/** Native Session JWT header for S (as upstream builds it). */
export async function sessionHeader(s: SigningKey, delegation: string | null): Promise<Record<string, unknown>> {
    const h: Record<string, unknown> = { typ: "poppy-session+jwt", alg: "ES256", kid: await thumbprint(s.publicJwk as EcPublicJwk) };
    if (delegation) h.poppy_dlg = delegation;
    return h;
}
