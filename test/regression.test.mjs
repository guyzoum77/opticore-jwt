// Regression tests for the opticore-jwt security fixes — run with `npm run build && npm test`.
// Target another copy of the package with:  OPTICORE_JWT_PATH=/path/to/opticore-jwt/dist/index.cjs
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { generateKeyPairSync, createHmac } from "node:crypto";

const require = createRequire(import.meta.url);
const { JWToken } = require(process.env.OPTICORE_JWT_PATH ?? "../dist/index.cjs");

// The package prints every StackTraceHandler to the console; keep the test output readable.
const quiet = (fn) => { const e = console.error, l = console.log; console.error = console.log = () => {}; try { return fn(); } finally { console.error = e; console.log = l; } };

const { privateKey: PRIVATE, publicKey: PUBLIC } = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
const OTHER = generateKeyPairSync("rsa", { modulusLength: 2048, publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } });
const now = () => Math.floor(Date.now() / 1000);
const b64 = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const rs256 = (payload = {}, options = {}) => JWToken.sign({ sub: "u1", ...payload }, PRIVATE, "RS256", "sha256", { expiresIn: 600, ...options });
const verifyRs = (token, options = {}) => JWToken.verify(token, PUBLIC, "sha256", { algorithm: "RS256", ...options });

test("RS256 is a real RSA signature: sign with the private key, verify with the public key", () => {
    const token = rs256({ role: "ADMIN" });
    const result = verifyRs(token);
    assert.equal(result.status, "VALID");
    assert.equal(result.payload.role, "ADMIN");
    // a genuine RSA signature is 256 bytes for a 2048-bit key (an HMAC-SHA256 would be 32)
    assert.equal(Buffer.from(token.split(".")[2], "base64url").length, 256);
});

test("RS256: a token signed by another key, or with a tampered payload, is rejected", () => {
    assert.equal(verifyRs(JWToken.sign({ sub: "u1" }, OTHER.privateKey, "RS256", "sha256", { expiresIn: 600 })).status, "INVALID");
    const [h, , s] = rs256().split(".");
    assert.equal(verifyRs(`${h}.${b64({ sub: "u1", role: "ADMIN", exp: now() + 600 })}.${s}`).status, "INVALID");
});

test("ALGORITHM CONFUSION: an HS256 token forged with the PUBLIC key as the secret is rejected", () => {
    const h = b64({ alg: "HS256", typ: "JWT" });
    const p = b64({ sub: "attacker", role: "ADMIN", exp: now() + 600 });
    const sig = createHmac("sha256", PUBLIC).update(`${h}.${p}`).digest("base64url");
    assert.equal(JWToken.verify(`${h}.${p}.${sig}`, PUBLIC, "sha256", {}).status, "INVALID");
    assert.equal(JWToken.verify(`${h}.${p}.${sig}`, PUBLIC, "sha256", { algorithm: "RS256" }).status, "INVALID");
});

test("alg:none is rejected", () => {
    const token = `${b64({ alg: "none", typ: "JWT" })}.${b64({ sub: "u1", exp: now() + 600 })}.`;
    assert.equal(JWToken.verify(token, "secret", "sha256", {}).status, "INVALID");
});

test("sign refuses the algorithms it cannot really implement (ES*, PS*, none) instead of silently using an HMAC", () => {
    for (const alg of ["ES256", "PS256", "none"]) {
        assert.throws(() => quiet(() => JWToken.sign({ sub: "u1" }, PRIVATE, alg, "sha256", {})), undefined, alg);
    }
});

test("sign refuses to use a PEM key as an HMAC secret, and a non-PEM secret as an RSA key", () => {
    assert.throws(() => quiet(() => JWToken.sign({ sub: "u1" }, PRIVATE, "HS256", "sha256", {})));
    assert.throws(() => quiet(() => JWToken.sign({ sub: "u1" }, "just-a-secret", "RS256", "sha256", {})));
});

test("EXPIRY IS ENFORCED even when no clockTolerance is given (was: NaN comparison => never expired)", () => {
    const expired = JWToken.sign({ sub: "u1", exp: now() - 60 }, "0123456789abcdef0123456789abcdef", "HS256", "sha256", {});
    assert.equal(JWToken.verify(expired, "0123456789abcdef0123456789abcdef", "sha256", {}).status, "EXPIRED");
    assert.equal(verifyRs(rs256({ exp: now() - 60 }, { expiresIn: undefined })).status, "EXPIRED");
});

test("clockTolerance is honoured; nbf in the future is rejected", () => {
    const secret = "0123456789abcdef0123456789abcdef";
    const justExpired = JWToken.sign({ sub: "u1", exp: now() - 5 }, secret, "HS256", "sha256", {});
    assert.equal(JWToken.verify(justExpired, secret, "sha256", { clockTolerance: 30 }).status, "VALID");
    const notYet = JWToken.sign({ sub: "u1", nbf: now() + 600 }, secret, "HS256", "sha256", {});
    assert.equal(JWToken.verify(notYet, secret, "sha256", {}).status, "INVALID");
});

test("a non-numeric exp is rejected", () => {
    const secret = "0123456789abcdef0123456789abcdef";
    assert.equal(JWToken.verify(JWToken.sign({ sub: "u1", exp: "never" }, secret, "HS256", "sha256", {}), secret, "sha256", {}).status, "EXPIRED");
});

test("malformed tokens are answered with INVALID, they never throw", () => {
    for (const bad of ["", "a", "a.b", "a.b.c.d", "not.a.jwt", `${b64("x")}.${b64("y")}.zzz`, "....", null, undefined, 42, {}, `${b64({ alg: "HS256" })}.!!!.sig`]) {
        assert.equal(JWToken.verify(bad, "secret", "sha256", {}).status, "INVALID", String(bad));
    }
});

test("verify does not mutate the caller's options object", () => {
    const options = Object.freeze({ algorithm: "RS256" });
    assert.doesNotThrow(() => verifyRs(rs256(), options));
    const shared = { algorithm: "RS256" };
    verifyRs(rs256(), shared);
    assert.equal("clockTimestamp" in shared, false);
});

test("issuer, audience (string or list), subject checks keep working", () => {
    const token = rs256({}, { issuer: "iss", audience: "aud" });
    assert.equal(verifyRs(token, { issuer: "iss", audience: "aud" }).status, "VALID");
    assert.equal(verifyRs(token, { audience: ["other", "aud"] }).status, "VALID");
    assert.equal(verifyRs(token, { issuer: "evil" }).status, "INVALID");
    assert.equal(verifyRs(token, { audience: "other" }).status, "INVALID");
});

test("HS* use the digest named by alg (RFC 7518); the README's HS256 + sha3-512 tokens need legacyHmacHash", () => {
    const secret = "my-secret-my-secret-my-secret-32";
    // the signAlgorithm argument no longer changes the HMAC: HS256 is always HMAC-SHA-256
    const token = JWToken.sign({ userId: 123 }, secret, "HS256", "sha3-512", { expiresIn: "2m", header: { alg: "HS256", typ: "JWT" } });
    const [h, p, s] = token.split(".");
    assert.equal(s, createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url"));
    const result = JWToken.verify(token, secret, "sha3-512", { algorithm: "HS256" });
    assert.equal(result.status, "VALID");
    assert.equal(result.payload.userId, 123);
    assert.equal(JWToken.verify(token, "wrong-secret-wrong-secret-wrong-1", "sha3-512", {}).status, "INVALID");

    // a token issued before 2.0 with a mismatching digest: refused by default, accepted with legacyHmacHash
    const legacy = JWToken.sign({ userId: 123 }, secret, "HS256", "sha3-512", { expiresIn: "2m", legacyHmacHash: true });
    const [lh, lp, ls] = legacy.split(".");
    assert.equal(ls, createHmac("sha3-512", secret).update(`${lh}.${lp}`).digest("base64url"));
    assert.equal(JWToken.verify(legacy, secret, "sha3-512", {}).status, "INVALID");
    assert.equal(JWToken.verify(legacy, secret, "sha3-512", { legacyHmacHash: true }).status, "VALID");
});

test("generateStoredRefreshToken uses a cryptographic RNG, not Math.random", () => {
    const original = Math.random;
    let calls = 0;
    Math.random = () => { calls += 1; return 0.5; };
    let a, b;
    try { a = JWToken.generateStoredRefreshToken("u1"); b = JWToken.generateStoredRefreshToken("u1"); } finally { Math.random = original; }
    assert.equal(calls, 0);
    assert.equal(a.token.length, 156);
    assert.notEqual(a.token, b.token);
});
