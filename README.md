# OptiCore JWT Module

Overview
------------
This JWT (JSON Web Token) package provides functionality for creating (signing) and verifying JWTs in a Node.js environment using TypeScript. JWTs are a compact, URL-safe means of representing claims between two parties.

Requirements
------------
* Node.js >= 26.12.1

Installation
------------
<blockquote>npm i opticore-jwt</blockquote>

<p align="center">

<a href="https://github.com/guyzoum77/opticore-jwt/actions?query=workflow%3ATests+branch%3Amaster"><img src="https://github.com/opticore-hashpassword/workflows/Tests/badge.svg?branch=master" alt="GitHub Actions Build Status"></a></p>


Usage
-------------
<blockquote>import {JWToken} from "opticore-jwt";</blockquote>

API Reference
-------------
1. sign
   
   Purpose:
   Creates a JSON Web Token (JWT) by encoding a payload with a specified secret and algorithm.
   
Signature:
```
sign(payload: object, privateSecretKey: string, headerAlgorithm: AlgorithmType, 
     signAlgorithm: HashAlgorithmType, options: SignOptionsInterface): string
```

**Parameters:**
* `payload` (object): The payload to include in the JWT. This typically contains user-specific data and claims.
* `privateSecretKey` (string): for `HS256`/`HS384`/`HS512`, the HMAC secret (at least 32 bytes); for `RS256`/`RS384`/`RS512`, a PEM RSA private key (at least 2048 bits).
* `headerAlgorithm` (`AlgorithmType`): the `alg` written in the header. Only `HS256`, `HS384`, `HS512`, `RS256`, `RS384` and `RS512` are supported (see [Security](#security)).
* `signAlgorithm` (`HashAlgorithmType`): ignored unless `legacyHmacHash: true`. Every algorithm uses the digest named by `alg` (RFC 7518): HS256/RS256 = SHA-256, HS384/RS384 = SHA-384, HS512/RS512 = SHA-512.
* `options` (`SignOptionsInterface`): claims and options (`expiresIn`, `notBefore`, `audience`, `subject`, `issuer`, `jwtId`, `noTimestamp`, `mutatePayload`, `header`, `encoding`, `allowInsecureKeySizes`, `allowInvalidAsymmetricKeyTypes`, `legacyHmacHash`).

**Returns:**
* `string`: The generated JWT.

**Throws** when the algorithm is not supported or the key does not satisfy the key policy (see [Security](#security)).

Example
```
import { JWToken } from 'opticore-jwt';
const payload = { userId: 123, role: "ROLE_ADMIN" };
// An HMAC secret must be at least 32 bytes long: load a random value from your environment,
// e.g. generated with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`
const secret = process.env.JWT_SECRET; // e.g. 'a-random-secret-of-at-least-32-bytes!'

const signOptions = {
    algorithm: 'HS256',
    expiresIn: '2m',
    audience: 'my-audience',
    subject: 'user',
    issuer: 'my-issuer',
    jwtId: 'unique-id',
    // do not set noTimestamp: the `iat` claim is required by verify's `maxAge` option
    header: { alg: 'HS256', typ: 'JWT' },
    encoding: 'base64'
};

const token: string = JWToken.sign(payload, secret, 'HS256', 'sha3-512', signOptions);
console.log('Generated Token:', token);
Generated Token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VySWQiOjEyMywicm9sZSI6IlJPTEVfQURNSU4iLCJleHAiOjE3MjE4MzMxNjMsImF1ZCI6Im15LWF1ZGllbmNlIiwic3ViIjoidXNlciIsImlzcyI6Im15LWlzc3VlciIsImp0aSI6InVuaXF1ZS1pZCJ9.3dW3Zq3WUD1ob0WVi0qTSst2JfzovzwtzX3F0Rqp8si7GvwdKYAAVkulgkWj1b6AMMYcUh5rtnHPmbPf3aiE3A
```

2. verify

   Purpose:
   Verifies the integrity of a JSON Web Token (JWT) and decodes its payload if the token is valid.

Signature:
```
verify(token: string, publicSecretKey: string, signAlgorithm: HashAlgorithmType, options: VerifyOptionsInterface): VerifyAccessTokenInterface
```
**Parameters:**
* `token` (string): The JWT to verify.
* `publicSecretKey` (string): the HMAC secret for HS* tokens, or the PEM RSA public key for RS* tokens.
* `signAlgorithm` (`HashAlgorithmType`): ignored unless `legacyHmacHash: true` (the digest is the one named by the header `alg`).
* `options` (`VerifyOptionsInterface`): `algorithm` (pins the expected header `alg`), `audience`, `subject`, `issuer`, `jwtId`, `maxAge`, `clockTolerance`, `clockTimestamp`, `requireExp` (refuse a token without `exp`), `requiredClaims` (e.g. `["sub", "iat"]`), `allowInsecureKeySizes`, `allowInvalidAsymmetricKeyTypes`, `legacyHmacHash`.

**Returns:**
* `VerifyAccessTokenInterface`: an object with a `status`. `verify` never throws on a malformed or forged token: it answers `INVALID`.

#### VerifyAccessTokenInterface contains :
* `status:` 'VALID' | 'EXPIRED' | 'INVALID';
* `payload?:` VerifyDecodePayloadInterface;
* `message?:` string;

Example
```
import { JWToken } from 'opticore-jwt';

const verifyOptions: VerifyOptionsInterface = {
    algorithm: 'HS256',
    audience: 'my-audience',
    subject: 'user',
    issuer: 'my-issuer',
    jwtId: 'unique-id',
    maxAge: '2h',
    clockTolerance: 10
};
const decodedPayload = JWToken.verify(token, secret, 'sha3-512', verifyOptions);
console.log('Decoded Payload:', decodedPayload);

Decoded Payload: {
  status: 'VALID',
  payload: {
    userId: 123,
    role: 'ROLE_ADMIN',
    exp: 1721860239,
    aud: 'my-audience',
    sub: 'user',
    iss: 'my-issuer',
    jti: 'unique-id',
    iat: 1721860119
  }
}
```

3. refreshToken
   
   Purpose:
   
   The `refreshToken` method is used to generate a new JSON Web Token (JWT) based on the payload of an existing token. This is particularly useful when the existing token has expired but the payload is still valid and can be reissued. The method verifies the original token and only refreshes it when its signature is valid, it is `EXPIRED`, and its other claims (`nbf`, `aud`, `sub`, `iss`, `jti`, `maxAge`) pass `verifyOptions`, and only within a grace window after its `exp` and before the absolute end of its chain (see `refreshOptions`); it then issues a new token with a fresh expiration time. Each refreshed token keeps `orig_iat`, the `iat` of the first token of the chain.

> `refreshToken` turns an expired **access** token into a new one: anyone who obtains an expired token (logs, backups) can use it within the grace window. For long sessions, prefer opaque server-side refresh tokens (`generateStoredRefreshToken`) that you can revoke.

Signature:
```
refreshToken(token: string, privateSecretKey: string, publicSecretKey: string, headerAlgorithm: AlgorithmType,
             signAlgorithm: HashAlgorithmType, signOptions: SignOptionsInterface, verifyOptions: VerifyOptionsInterface,
             expiresTime?: number, refreshOptions?: RefreshOptions): string | null
```

**Parameters:**
* `token` (string): The JWT to be refreshed. This token must be in the format `header.payload.signature`
* `privateSecretKey` (string): The key used to sign the new token (HMAC secret, or PEM RSA private key).
* `publicSecretKey` (string): The key used to verify the original token (the same HMAC secret, or the PEM RSA public key).
* `headerAlgorithm` (`AlgorithmType`): The `alg` of the new token (`HS256`, `HS384`, `HS512`, `RS256`, `RS384` or `RS512`).
* `signAlgorithm` (`HashAlgorithmType`): The HMAC digest (`'sha256' | 'sha512' | 'sha3-256' | 'sha3-512'`).
* `signOptions` (`SignOptionsInterface`): The sign options of the new token.
* `verifyOptions` (`VerifyOptionsInterface`): An object containing verification options such as `clockTolerance` and expected values for claims like `audience`, `issuer`, etc.
* `expiresTime` (number, optional): The absolute `exp` (seconds since the epoch) of the new token, used when `signOptions.expiresIn` is not set. Defaults to now + 1 hour. The new `exp` never exceeds `orig_iat + maxLifetime`.
* `refreshOptions` (`RefreshOptions`, optional):
  * `maxRefreshAfterExpiry` (`"15m"`, `"7d"`, seconds…): how long after its `exp` a token can still be refreshed. Defaults to the token's own lifetime (`exp - iat`), at most 7 days (7 days when the token has no `iat`).
  * `maxLifetime`: absolute lifetime of a chain of refreshed tokens, counted from `orig_iat`. Defaults to 30 days. A token with neither `orig_iat` nor `iat` is never refreshed.

**Return Value:**
* `string | null`: Returns a new JWT as a string if the original token is successfully verified and refreshed. Returns `null` if the token cannot be refreshed (e.g., if it is invalid, forged, still valid, or does not meet the required criteria).

Example
```
const token = 'your.jwt.token.here';
const secret = process.env.JWT_SECRET; // at least 32 bytes
const signOptions = { audience: 'my-audience', issuer: 'my-issuer' };
const verifyOptions = { clockTolerance: 10, algorithm: 'HS256', audience: 'my-audience', issuer: 'my-issuer' };

const newToken = JWToken.refreshToken(token, secret, secret, 'HS256', 'sha256', signOptions, verifyOptions);
if (newToken) {
    console.log('New Token:', newToken);
    // implement your logic 
} else {
    console.log('Token could not be refreshed.');
    // implement your logic 
}
```

4. generateStoredRefreshToken / hashRefreshToken

`JWToken.generateStoredRefreshToken(userId)` returns `{ userId, token, hashedToken, expiresToken, createdAt }`: send
`token` (156 random characters) to the client and store only `hashedToken`, its SHA-256 (hex). To check a refresh
token received from a client, compare `JWToken.hashRefreshToken(received)` with the stored `hashedToken`.

### **Notice**
```
it is recommended to use RS256/RS384/RS512 with an RSA key pair (>= 2048 bits): sign with the PEM private key and verify with the PEM public key.
And you must ensure that the algorithm passed as a parameter in the sign method must be the same as the one passed as a parameter in the verify method
```

Security
--------

### Breaking changes
* HMAC secrets shorter than 32 bytes are refused (sign throws, verify answers `INVALID`) unless `allowInsecureKeySizes: true`; an empty secret is always refused.
* RS256/RS384/RS512 are real RSA signatures (sign with a PEM private key, verify with the PEM public key); RSA keys must be at least 2048 bits and of type RSA.
* Only `HS256`, `HS384`, `HS512`, `RS256`, `RS384` and `RS512` are accepted. `none`, `ES*` and `PS*` (which used to be silently signed with an HMAC) are refused.
* `exp` and `nbf` are always enforced, even without `clockTolerance` (an expired token used to stay valid), and must be finite numbers.
* `maxAge` requires a numeric `iat`: a token signed with `noTimestamp: true` is `INVALID` when verified with `maxAge`.
* A header carrying `crit` is refused.
* Tokens longer than 64 KiB are refused.
* `refreshToken` re-checks the claims of the expired token against `verifyOptions` and the new token always carries an `exp` (now + 1 hour by default).
* HS256/HS384/HS512 use SHA-256/SHA-384/SHA-512 as RFC 7518 requires; the `signAlgorithm` argument no longer changes the HMAC. **Tokens signed with a mismatching digest (e.g. the former README example `HS256` + `'sha3-512'`) are `INVALID`** unless `legacyHmacHash: true` is passed to `verify` (and to `refreshToken`'s `verifyOptions`); use it only during a migration, then re-issue the tokens.
* `refreshToken` refuses a token expired for longer than `maxRefreshAfterExpiry` (default: its own lifetime, at most 7 days) or whose chain (`orig_iat`) is older than `maxLifetime` (default 30 days), and a token with neither `orig_iat` nor `iat`.
* `generateStoredRefreshToken` returns the clear token in `token` and its SHA-256 in `hashedToken` (which used to hold the clear token): store `hashedToken`, send `token`.

### Algorithms and keys
| `alg` | Key used by `sign` | Key used by `verify` | Requirement |
|---|---|---|---|
| `HS256`, `HS384`, `HS512` | shared secret | the same secret | non-empty, at least 32 bytes (UTF-8), never a PEM key |
| `RS256`, `RS384`, `RS512` | PEM RSA private key | PEM RSA public key | RSA key, modulus at least 2048 bits |

* An HS* token is never verified with a PEM key and an RS* token never with a plain secret (algorithm confusion is refused).
* `options.algorithm` in `verify` pins the expected header `alg`; set it.
* HMAC signatures are compared in constant time, and only the canonical base64url spelling of a signature is accepted.
* `jku`, `x5u`, `kid` headers are never dereferenced.

### Verification limits
* Tokens longer than 64 KiB (65 536 characters), not made of three base64url parts, or whose header/payload is not a JSON object are `INVALID` (`verify` never throws on such input).
* `exp`: the token is `EXPIRED` when `now >= exp + clockTolerance`, or when `exp` is present but not a finite number.
* `nbf`: the token is `INVALID` when `now < nbf - clockTolerance`, or when `nbf` is present but not a finite number.
* `clockTolerance` defaults to `0` seconds.
* `maxAge`: the token is `INVALID` when `iat` is missing or not a finite number, or when it is older than `maxAge`.
* A header with a `crit` parameter is `INVALID` (no extension is understood, RFC 7515 §4.1.11).

### Opt-out options
Both options are accepted by `sign` (in `SignOptionsInterface`) and `verify` (in `VerifyOptionsInterface`) and must be booleans.

* `allowInsecureKeySizes: true` accepts HMAC secrets shorter than 32 bytes and RSA keys smaller than 2048 bits.

> **Warning:** a short HMAC secret can be brute-forced offline from any token, and RSA keys under 2048 bits can be factored: anyone who succeeds can forge tokens. Only use this option to read legacy tokens while you rotate keys. An empty secret is refused even with this option.

* `allowInvalidAsymmetricKeyTypes: true` lets an RS* algorithm use a PEM key that is not an RSA key.

> **Warning:** using a key whose type does not match the algorithm defeats the key policy; keep it disabled unless you know exactly why you need it.

Security Issues
---------------
https://github.com/guyzoum77/opticore-jwt/issues

Contributing
------------
OptiCore jwt module is an Open Source, so if you would like to contribute, you're welcome. Clone repository and open pull request.

About
--------
OptiCore jwt module is led by **Guy-serge Kouacou** and supported by **Guy-serge Kouacou**

