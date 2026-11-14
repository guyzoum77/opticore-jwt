// Security tests for opticore-jwt, run against the BUILT package (dist/) like a consumer would.
// Run with `npm run build && npm test`.
import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { generateKeyPairSync, createHmac, createSign } from "node:crypto";

const require = createRequire(import.meta.url);
const { JWToken } = require(process.env.OPTICORE_JWT_PATH ?? "../dist/index.cjs");

const quiet = (fn) => { const e = console.error, l = console.log; console.error = console.log = () => {}; try { return fn(); } finally { console.error = e; console.log = l; } };
const pem = { publicKeyEncoding: { type: "spki", format: "pem" }, privateKeyEncoding: { type: "pkcs8", format: "pem" } };
const RSA = generateKeyPairSync("rsa", { modulusLength: 2048, ...pem });
const RSA_1024 = generateKeyPairSync("rsa", { modulusLength: 1024, ...pem });
const EC = generateKeyPairSync("ec", { namedCurve: "P-256", ...pem });
const SECRET = "0123456789abcdef0123456789abcdef";
const now = () => Math.floor(Date.now() / 1000);
const b64 = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");
const hs = (header, payload, secret = SECRET) => {
    const h = b64(header), p = b64(payload);
    return `${h}.${p}.${createHmac("sha256", secret).update(`${h}.${p}`).digest("base64url")}`;
};
const rs = (header, payload, key) => {
    const h = b64(header), p = b64(payload);
    const s = createSign("RSA-SHA256"); s.update(`${h}.${p}`); s.end();
    return `${h}.${p}.${s.sign(key).toString("base64url")}`;
};

test("HMAC: an empty secret is refused for signing and verifying (anyone could forge with it)", () => {
    assert.throws(() => quiet(() => JWToken.sign({ sub: "u" }, "", "HS256", "sha256", {})));
    assert.throws(() => quiet(() => JWToken.sign({ sub: "u" }, "", "HS256", "sha256", { allowInsecureKeySizes: true })));
    const forged = hs({ alg: "HS256", typ: "JWT" }, { sub: "admin", exp: now() + 60 }, "");
    assert.equal(JWToken.verify(forged, "", "sha256", {}).status, "INVALID");
    assert.equal(JWToken.verify(forged, "", "sha256", { allowInsecureKeySizes: true }).status, "INVALID");
});

test("HMAC: a secret shorter than 32 bytes is refused unless allowInsecureKeySizes is set", () => {
    assert.throws(() => quiet(() => JWToken.sign({ sub: "u" }, "short-secret", "HS256", "sha256", {})));
    const token = JWToken.sign({ sub: "u" }, "short-secret", "HS256", "sha256", { allowInsecureKeySizes: true });
    assert.equal(JWToken.verify(token, "short-secret", "sha256", {}).status, "INVALID");
    assert.equal(JWToken.verify(token, "short-secret", "sha256", { allowInsecureKeySizes: true }).status, "VALID");
});

test("RSA: a key smaller than 2048 bits is refused unless allowInsecureKeySizes is set", () => {
    assert.throws(() => quiet(() => JWToken.sign({ sub: "u" }, RSA_1024.privateKey, "RS256", "sha256", {})));
    const weak = rs({ alg: "RS256", typ: "JWT" }, { sub: "u", exp: now() + 60 }, RSA_1024.privateKey);
    assert.equal(JWToken.verify(weak, RSA_1024.publicKey, "sha256", {}).status, "INVALID");
    assert.equal(JWToken.verify(weak, RSA_1024.publicKey, "sha256", { allowInsecureKeySizes: true }).status, "VALID");
});

test("RSA: an RS256 token is never verified with a non-RSA (EC) key", () => {
    assert.throws(() => quiet(() => JWToken.sign({ sub: "u" }, EC.privateKey, "RS256", "sha256", {})));
    const token = `${b64({ alg: "RS256" })}.${b64({ sub: "u" })}.AAAA`;
    assert.equal(JWToken.verify(token, EC.publicKey, "sha256", {}).status, "INVALID");
});

test("alg none / unknown / mixed-case / missing alg are all rejected", () => {
    for (const alg of ["none", "None", "NONE", "hs256", "ES256", "PS256", "", undefined, null, 1, ["HS256"]]) {
        const h = b64({ alg, typ: "JWT" }), p = b64({ sub: "u", exp: now() + 60 });
        const sig = createHmac("sha256", SECRET).update(`${h}.${p}`).digest("base64url");
        assert.equal(JWToken.verify(`${h}.${p}.${sig}`, SECRET, "sha256", {}).status, "INVALID", String(alg));
        assert.equal(JWToken.verify(`${h}.${p}.`, SECRET, "sha256", {}).status, "INVALID", String(alg));
    }
});

test("algorithm swap RS256 -> HS256 with the public key as HMAC secret is rejected", () => {
    const forged = hs({ alg: "HS256", typ: "JWT" }, { sub: "admin", exp: now() + 60 }, RSA.publicKey);
    assert.equal(JWToken.verify(forged, RSA.publicKey, "sha256", {}).status, "INVALID");
    assert.equal(JWToken.verify(forged, RSA.publicKey, "sha256", { allowInsecureKeySizes: true, allowInvalidAsymmetricKeyTypes: true }).status, "INVALID");
});

test("the expected algorithm option pins the header alg", () => {
    const token = JWToken.sign({ sub: "u" }, SECRET, "HS256", "sha256", { expiresIn: 60 });
    assert.equal(JWToken.verify(token, SECRET, "sha256", { algorithm: "HS256" }).status, "VALID");
    assert.equal(JWToken.verify(token, SECRET, "sha256", { algorithm: "HS512" }).status, "INVALID");
});

test("HMAC signature malleability: an alternative base64url spelling of the same signature bytes is rejected", () => {
    const token = JWToken.sign({ sub: "u" }, SECRET, "HS256", "sha256", { expiresIn: 60 });
    const [h, p, s] = token.split(".");
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    const last = s.at(-1);
    const twin = alphabet[alphabet.indexOf(last) ^ 1]; // flips one of the 2 unused padding bits
    const mutated = `${h}.${p}.${s.slice(0, -1)}${twin}`;
    assert.deepEqual(Buffer.from(mutated.split(".")[2], "base64url"), Buffer.from(s, "base64url"));
    assert.equal(JWToken.verify(token, SECRET, "sha256", {}).status, "VALID");
    assert.equal(JWToken.verify(mutated, SECRET, "sha256", {}).status, "INVALID");
});

test("RSA signature malleability: an alternative spelling of the signature is rejected", () => {
    const token = JWToken.sign({ sub: "u" }, RSA.privateKey, "RS256", "sha256", { expiresIn: 60 });
    const [h, p, s] = token.split(".");
    const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    // 256 bytes -> 342 chars with 4 unused bits in the last char
    const mutated = `${h}.${p}.${s.slice(0, -1)}${alphabet[alphabet.indexOf(s.at(-1)) ^ 1]}`;
    assert.equal(JWToken.verify(token, RSA.publicKey, "sha256", {}).status, "VALID");
    assert.equal(JWToken.verify(mutated, RSA.publicKey, "sha256", {}).status, "INVALID");
});

test("tampered header, payload or signature are rejected", () => {
    const token = JWToken.sign({ sub: "u", role: "USER" }, SECRET, "HS256", "sha256", { expiresIn: 60 });
    const [h, p, s] = token.split(".");
    assert.equal(JWToken.verify(`${h}.${b64({ sub: "u", role: "ADMIN" })}.${s}`, SECRET, "sha256", {}).status, "INVALID");
    assert.equal(JWToken.verify(`${b64({ alg: "HS256", typ: "JWT", kid: "x" })}.${p}.${s}`, SECRET, "sha256", {}).status, "INVALID");
    assert.equal(JWToken.verify(`${h}.${p}.${s.slice(0, -2)}AA`, SECRET, "sha256", {}).status, "INVALID");
});

test("a header with an unknown critical extension (crit) is rejected", () => {
    const token = hs({ alg: "HS256", typ: "JWT", crit: ["exp-ext"], "exp-ext": true }, { sub: "u", exp: now() + 60 });
    assert.equal(JWToken.verify(token, SECRET, "sha256", {}).status, "INVALID");
});

test("jku / x5u / kid headers are never dereferenced (no SSRF, no key injection)", () => {
    const attacker = generateKeyPairSync("rsa", { modulusLength: 2048, ...pem });
    const token = rs({ alg: "RS256", jku: "http://127.0.0.1:1/jwks", x5u: "http://127.0.0.1:1/x5u", kid: "../../etc/passwd", jwk: { kty: "RSA" } },
        { sub: "admin", exp: now() + 60 }, attacker.privateKey);
    assert.equal(JWToken.verify(token, RSA.publicKey, "sha256", {}).status, "INVALID");
});

test("exp: Infinity / huge or non-finite values and expired tokens", () => {
    const h = b64({ alg: "HS256", typ: "JWT" });
    const p = Buffer.from('{"sub":"u","exp":1e400}').toString("base64url"); // JSON.parse -> Infinity
    const sig = createHmac("sha256", SECRET).update(`${h}.${p}`).digest("base64url");
    assert.equal(JWToken.verify(`${h}.${p}.${sig}`, SECRET, "sha256", {}).status, "EXPIRED");
    assert.equal(JWToken.verify(hs({ alg: "HS256" }, { sub: "u", exp: now() - 1 }), SECRET, "sha256", {}).status, "EXPIRED");
    assert.equal(JWToken.verify(hs({ alg: "HS256" }, { sub: "u", exp: null }), SECRET, "sha256", {}).status, "EXPIRED");
    assert.equal(JWToken.verify(hs({ alg: "HS256" }, { sub: "u", nbf: "0" }), SECRET, "sha256", {}).status, "INVALID");
});

test("maxAge cannot be bypassed by omitting iat", () => {
    const noIat = JWToken.sign({ sub: "u" }, SECRET, "HS256", "sha256", { noTimestamp: true, expiresIn: 600 });
    assert.equal(JWToken.verify(noIat, SECRET, "sha256", { maxAge: "1h" }).status, "INVALID");
    const old = hs({ alg: "HS256" }, { sub: "u", iat: now() - 7200, exp: now() + 600 });
    assert.equal(JWToken.verify(old, SECRET, "sha256", { maxAge: "1h" }).status, "INVALID");
    const fresh = JWToken.sign({ sub: "u" }, SECRET, "HS256", "sha256", { expiresIn: 600 });
    assert.equal(JWToken.verify(fresh, SECRET, "sha256", { maxAge: "1h" }).status, "VALID");
});

test("oversized tokens are rejected without being parsed", () => {
    const big = hs({ alg: "HS256" }, { sub: "u", pad: "x".repeat(70 * 1024) });
    assert.equal(JWToken.verify(big, SECRET, "sha256", {}).status, "INVALID");
});

test("__proto__ in the payload does not pollute Object.prototype", () => {
    const h = b64({ alg: "HS256" });
    const p = Buffer.from('{"sub":"u","__proto__":{"polluted":true},"constructor":{"prototype":{"polluted2":true}}}').toString("base64url");
    const sig = createHmac("sha256", SECRET).update(`${h}.${p}`).digest("base64url");
    const result = JWToken.verify(`${h}.${p}.${sig}`, SECRET, "sha256", {});
    assert.equal(result.status, "VALID");
    assert.equal({}.polluted, undefined);
    assert.equal({}.polluted2, undefined);
    const resigned = JWToken.sign(result.payload, SECRET, "HS256", "sha256", {});
    assert.equal(typeof resigned, "string");
    assert.equal({}.polluted, undefined);
});

test("refreshToken: refreshed token always carries an exp (was: exp undefined => never expires)", () => {
    const expired = JWToken.sign({ sub: "u", exp: now() - 10 }, SECRET, "HS256", "sha256", {});
    const refreshed = JWToken.refreshToken(expired, SECRET, SECRET, "HS256", "sha256", {}, {});
    assert.equal(typeof refreshed, "string");
    const result = JWToken.verify(refreshed, SECRET, "sha256", {});
    assert.equal(result.status, "VALID");
    assert.equal(typeof result.payload.exp, "number");
    assert.ok(result.payload.exp > now() && result.payload.exp <= now() + 3601);
});

test("refreshToken: an expired token for another audience / issuer is NOT refreshed", () => {
    const expired = JWToken.sign({ sub: "u", exp: now() - 10 }, SECRET, "HS256", "sha256", { audience: "other-app", issuer: "evil" });
    assert.equal(JWToken.refreshToken(expired, SECRET, SECRET, "HS256", "sha256", {}, { audience: "my-app" }), null);
    assert.equal(JWToken.refreshToken(expired, SECRET, SECRET, "HS256", "sha256", {}, { issuer: "me" }), null);
    assert.equal(typeof JWToken.refreshToken(expired, SECRET, SECRET, "HS256", "sha256", {}, { audience: "other-app" }), "string");
});

test("refreshToken: a forged or still-valid token is not refreshed", () => {
    const forged = hs({ alg: "HS256" }, { sub: "admin", exp: now() - 10 }, "another-secret-another-secret-123");
    assert.equal(JWToken.refreshToken(forged, SECRET, SECRET, "HS256", "sha256", {}, {}), null);
    const valid = JWToken.sign({ sub: "u" }, SECRET, "HS256", "sha256", { expiresIn: 600 });
    assert.equal(JWToken.refreshToken(valid, SECRET, SECRET, "HS256", "sha256", {}, {}), null);
});

test("HMAC comparison: verification time does not depend on how many signature bytes match", () => {
    const token = JWToken.sign({ sub: "u" }, SECRET, "HS256", "sha256", { expiresIn: 600 });
    const [h, p, s] = token.split(".");
    const wrongFirst = `${h}.${p}.${(s[0] === "A" ? "B" : "A")}${s.slice(1)}`;
    const wrongLast = `${h}.${p}.${s.slice(0, -2)}${s.at(-2) === "A" ? "B" : "A"}${s.at(-1)}`;
    const time = (t) => { const start = process.hrtime.bigint(); for (let i = 0; i < 3000; i++) JWToken.verify(t, SECRET, "sha256", {}); return Number(process.hrtime.bigint() - start); };
    time(wrongFirst); time(wrongLast); // warm-up
    const a = time(wrongFirst), b = time(wrongLast);
    assert.ok(Math.max(a, b) / Math.min(a, b) < 3, `ratio ${a}/${b}`);
});

test("sign with undefined options does not throw a TypeError", () => {
    const token = JWToken.sign({ sub: "u" }, SECRET, "HS256", "sha256", undefined);
    assert.equal(JWToken.verify(token, SECRET, "sha256", undefined).status, "VALID");
});
