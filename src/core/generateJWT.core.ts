import {AlgorithmType} from "../types/algorithm.type";
import {BaseUrlUtils} from "../utils/baseUrl.utils";
import {BinaryToTextEncoding, createHash, createHmac, createPrivateKey, createPublicKey, createSign, createVerify, KeyObject, randomInt, timingSafeEqual} from "node:crypto";
import {HashAlgorithmType} from "../types/hashAlgorithm.type";
import {SignOptionsInterface as SignOptions} from "../interfaces/signOptions.interface";
import {JwtHeader} from "../interfaces/jwtHeader.interface";
import {VerifyOptionsInterface as VerifyOptions} from "../interfaces/verifyOptions.interface";
import {ErrorMessage as msg} from "../exceptions/messages/error.message";
import StackTraceHandler from "../exceptions/handler/stackTrace.handler";
import {HttpStatusCodesConstant as status} from "../utils/constants/httpStatusCode.constant";
import {VerifyDecodePayloadInterface as VerifyDecodePayload} from "../interfaces/VerifyDecodePayload.interface";
import {VerifyAccessTokenInterface as VerifyResult} from "../interfaces/VerifyAccessTokenInterface";
import {TokenStatusEnum as tokenStatus} from "../enums/tokenStatus.enum";
import {charsetConstant as charset} from "../utils/constants/charset.constant";
import {RefreshOptionsInterface as RefreshOptions} from "../interfaces/refreshOptions.interface";
import {StoredRefreshTokenInterface as StoredRefreshToken} from "../interfaces/storedRefreshToken.interface";

/**
 * HS256/384/512 = HMAC with a shared secret; RS256/384/512 = RSASSA-PKCS1-v1_5 with a PEM key pair.
 * Every other algorithm (none, ES*, PS*) used to be silently signed with an HMAC: it is now refused.
 */
const HMAC_ALGORITHMS: ReadonlySet<string> = new Set(["HS256", "HS384", "HS512"]);
/** RFC 7518 §3.2: the HMAC digest is the one named by `alg`, whatever `signAlgorithm` says (unless legacyHmacHash). */
const HMAC_HASHES: Readonly<Record<string, string>> = { HS256: "sha256", HS384: "sha384", HS512: "sha512" };
const RSA_ALGORITHMS: Readonly<Record<string, string>> = { RS256: "RSA-SHA256", RS384: "RSA-SHA384", RS512: "RSA-SHA512" };

const isPemKey = (key: unknown): boolean => typeof key === "string" && key.includes("-----BEGIN");
const isRsaAlgorithm = (alg: unknown): alg is keyof typeof RSA_ALGORITHMS =>
    typeof alg === "string" && Object.prototype.hasOwnProperty.call(RSA_ALGORITHMS, alg);
const isSupportedAlgorithm = (alg: unknown): boolean => typeof alg === "string" && (HMAC_ALGORITHMS.has(alg) || isRsaAlgorithm(alg));
const toBase64Url = (value: string): string => value.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_");
const fromBase64Url = (value: string): Buffer => Buffer.from(value.replace(/-/g, "+").replace(/_/g, "/"), "base64");

/** Minimum HMAC secret length in bytes (256 bits, RFC 7518 §3.2) and minimum RSA modulus length in bits. */
const MIN_HMAC_SECRET_BYTES: number = 32;
const MIN_RSA_MODULUS_BITS: number = 2048;
/** Upper bound on the size of a token accepted by verify (protects JSON.parse / crypto from oversized input). */
const MAX_TOKEN_LENGTH: number = 64 * 1024;

interface KeyPolicy {
    allowInsecureKeySizes?: boolean;
    allowInvalidAsymmetricKeyTypes?: boolean;
    legacyHmacHash?: boolean;
}

/** Default and upper bound of the refresh grace window, and default absolute lifetime of a refreshed chain. */
const DEFAULT_MAX_REFRESH_AFTER_EXPIRY: number = 7 * 86400;
const DEFAULT_MAX_LIFETIME: number = 30 * 86400;

/**
 * The digest of an HS* HMAC: the one named by `alg` (HS256 = sha256, HS384 = sha384, HS512 = sha512), so the three
 * algorithms can no longer be the same MAC under a different name; `signAlgorithm` only with `legacyHmacHash`.
 */
function hmacHash(alg: string, hashAlgorithm: HashAlgorithmType, policy: KeyPolicy): string {
    return policy.legacyHmacHash === true ? hashAlgorithm : HMAC_HASHES[alg];
}

/**
 * Returns an error message when the key cannot safely be used with the algorithm, or null when it can.
 * HMAC: the secret must be a non-empty string of at least 32 bytes (shorter secrets only with allowInsecureKeySizes; empty never).
 * RSA: the key must be a PEM RSA key (other types only with allowInvalidAsymmetricKeyTypes) of at least 2048 bits
 * (smaller only with allowInsecureKeySizes).
 */
function keyPolicyError(key: unknown, alg: string, policy: KeyPolicy): string | null {
    if (typeof key !== "string" || key.length === 0) {
        return "A non-empty string key is required.";
    }
    if (HMAC_ALGORITHMS.has(alg)) {
        if (isPemKey(key)) {
            // Algorithm confusion guard: a PEM key is never an HMAC secret.
            return "An HMAC (HS*) token must be signed with a secret, not a PEM key.";
        }
        if (Buffer.byteLength(key, "utf8") < MIN_HMAC_SECRET_BYTES && policy.allowInsecureKeySizes !== true) {
            return `An HMAC secret must be at least ${MIN_HMAC_SECRET_BYTES} bytes long (set allowInsecureKeySizes to bypass).`;
        }
        return null;
    }
    if (isRsaAlgorithm(alg)) {
        if (!isPemKey(key)) {
            return "An RSA (RS*) token must be signed with a PEM private key and verified with a PEM public key.";
        }
        let keyObject: KeyObject;
        try {
            keyObject = key.includes("PRIVATE KEY") ? createPrivateKey(key) : createPublicKey(key);
        } catch {
            return "The PEM key could not be parsed.";
        }
        if (keyObject.asymmetricKeyType !== "rsa" && policy.allowInvalidAsymmetricKeyTypes !== true) {
            return `An RS* algorithm requires an RSA key, got ${String(keyObject.asymmetricKeyType)}.`;
        }
        const modulusLength: number | undefined = keyObject.asymmetricKeyDetails?.modulusLength;
        if (typeof modulusLength === "number" && modulusLength < MIN_RSA_MODULUS_BITS && policy.allowInsecureKeySizes !== true) {
            return `An RSA key must be at least ${MIN_RSA_MODULUS_BITS} bits long (set allowInsecureKeySizes to bypass).`;
        }
        return null;
    }
    return msg.algErrMsg;
}

function computeSignature(signingInput: string, key: string, alg: string, hashAlgorithm: HashAlgorithmType, encoding: string | undefined, policy: KeyPolicy): string {
    if (!isSupportedAlgorithm(alg)) {
        throw new StackTraceHandler(msg.algErrTitle, msg.algErrName, msg.algErrMsg, JWToken.codeStatus, true);
    }
    const keyError: string | null = keyPolicyError(key, alg, policy);
    if (keyError) {
        throw new StackTraceHandler(msg.algTypeErrTitle, msg.algTypeErrName, keyError, JWToken.codeStatus, true);
    }
    if (HMAC_ALGORITHMS.has(alg)) {
        return toBase64Url(createHmac(hmacHash(alg, hashAlgorithm, policy), key).update(signingInput).digest(<BinaryToTextEncoding>encoding || "base64"));
    }
    const signer = createSign(RSA_ALGORITHMS[alg]);
    signer.update(signingInput);
    signer.end();
    return toBase64Url(signer.sign(key).toString("base64"));
}

function signatureMatches(signingInput: string, signature: string, key: string, alg: string, hashAlgorithm: HashAlgorithmType, policy: KeyPolicy): boolean {
    try {
        if (keyPolicyError(key, alg, policy)) return false;
        if (HMAC_ALGORITHMS.has(alg)) {
            // Compare the canonical base64url strings in constant time (a byte comparison would accept
            // several textual encodings of the same signature, i.e. a malleable token).
            const expected: Buffer = Buffer.from(toBase64Url(createHmac(hmacHash(alg, hashAlgorithm, policy), key).update(signingInput).digest("base64")));
            const provided: Buffer = Buffer.from(signature);
            return expected.length === provided.length && timingSafeEqual(expected, provided);
        }
        if (!isRsaAlgorithm(alg)) return false;
        const signatureBytes: Buffer = fromBase64Url(signature);
        if (toBase64Url(signatureBytes.toString("base64")) !== signature) return false;
        const verifier = createVerify(RSA_ALGORITHMS[alg]);
        verifier.update(signingInput);
        verifier.end();
        return verifier.verify(key, signatureBytes);
    } catch {
        return false;
    }
}

const isFiniteNumber = (value: unknown): value is number => typeof value === "number" && Number.isFinite(value);

export class JWToken {
    
    static codeStatus: status = status.NOT_ACCEPTABLE;

    /**
     *
     * @param time
     * @protected
     */
    protected static toSeconds(time: string | number): number {
        if (typeof time === 'string') {
            const match: RegExpMatchArray | null = time.match(/^(\d+)([smhd])$/);
            if (!match) {
                throw new StackTraceHandler(msg.timeFormatErrTitle, msg.timeFormatErrName, msg.timeFormatErrMsg, this.codeStatus, true);
            }
            const value: number = parseInt(match[1], 10);
            const unit: string = match[2];
            switch (unit) {
                case 's': return value;
                case 'm': return value * 60;
                case 'h': return value * 3600;
                case 'd': return value * 86400;
                default: throw new StackTraceHandler(msg.timeUnitErrTitle, msg.timeUnitErrName, msg.timeUnitErrMsg, this.codeStatus, true);
            }
        }
        return time;
    }

    /**
     *
     * @param tokenAudience
     * @param audience
     * @protected
     */
    protected static validateAudience(tokenAudience: string | string[], audience: string | string[]): boolean {
        if (Array.isArray(audience)) {
            return Array.isArray(tokenAudience)
                ? audience.some((aud: string) => tokenAudience.includes(aud))
                : audience.includes(tokenAudience);
        } else {
            return Array.isArray(tokenAudience)
                ? tokenAudience.includes(audience)
                : tokenAudience === audience;
        }
    }

    /**
     *
     * @param payload
     * @param secretKey
     * @param headerAlgorithm
     * @param signAlgorithm
     * @param options
     */
    static sign(payload: object, secretKey: string, headerAlgorithm: AlgorithmType, signAlgorithm: HashAlgorithmType, options: SignOptions): string {
        options = options || {};
        const currentTimestamp: number = Math.floor(Date.now() / 1000);
        const fullPayload = {
            ...payload,
            ...(options.expiresIn && { exp: currentTimestamp + this.toSeconds(options.expiresIn) }),
            ...(options.notBefore && { nbf: currentTimestamp + this.toSeconds(options.notBefore) }),
            ...(options.audience && { aud: options.audience }),
            ...(options.subject && { sub: options.subject }),
            ...(options.issuer && { iss: options.issuer }),
            ...(options.jwtId && { jti: options.jwtId }),
            ...(options.noTimestamp ? {} : { iat: currentTimestamp })
        };

        if (options.mutatePayload) {
            Object.assign(payload, fullPayload);
        }

        const fullHeader: JwtHeader = { alg: headerAlgorithm, typ: 'JWT', ...options.header };

        const encodedHeader: string  = BaseUrlUtils.base64UrlEncode(JSON.stringify(fullHeader));
        const encodedPayload: string = BaseUrlUtils.base64UrlEncode(JSON.stringify(fullPayload));

        const signature: string = computeSignature(`${encodedHeader}.${encodedPayload}`, secretKey, String(fullHeader.alg), signAlgorithm, options.encoding, options);

        return `${encodedHeader}.${encodedPayload}.${signature}`;
    }


    /**
     *
     * @param token
     * @param secretKey
     * @param signAlgorithm
     * @param options
     *
     * Return a valid as status and payload after all verification conditions are met.
     * Security rules: only HS256/384/512 and RS256/384/512 are accepted (never "none"); an HS* token is never
     * verified with a PEM key and an RS* token never with a plain secret (algorithm confusion); HMAC secrets must
     * be >= 32 bytes and RSA keys >= 2048 bits unless `allowInsecureKeySizes` is true; a header carrying `crit`
     * is rejected (no extension is understood); exp/nbf must be finite numbers and are always enforced;
     * `maxAge` requires a numeric `iat` (a token without `iat` is INVALID when maxAge is set); tokens longer
     * than 64 KiB are rejected without being parsed.
     */
    static verify(token: string, secretKey: string, signAlgorithm: HashAlgorithmType, options: VerifyOptions): VerifyResult {
        options = options || {};
        const parts: string[] = typeof token === "string" && token.length <= MAX_TOKEN_LENGTH ? token.split(".") : [];
        if (parts.length !== 3 || parts.some((part: string) => !/^[A-Za-z0-9_-]+$/.test(part))) {
            return { status: tokenStatus.invalid, message: msg.signErrMsg };
        }
        const [headerB64, payloadB64, signature] = parts;

        let decodedHeader: JwtHeader;
        let payload: VerifyDecodePayload;
        try {
            decodedHeader = JSON.parse(BaseUrlUtils.base64UrlDecode(headerB64));
            payload = JSON.parse(BaseUrlUtils.base64UrlDecode(payloadB64));
        } catch {
            return { status: tokenStatus.invalid, message: msg.signErrMsg };
        }
        if (!decodedHeader || typeof decodedHeader !== "object" || !payload || typeof payload !== "object" || Array.isArray(payload)) {
            return { status: tokenStatus.invalid, message: msg.signErrMsg };
        }
        if (options.algorithm && decodedHeader.alg !== options.algorithm) {
            return { status: tokenStatus.invalid, message: msg.algErrMsg };
        }
        if (!isSupportedAlgorithm(decodedHeader.alg)) {
            return { status: tokenStatus.invalid, message: msg.algErrMsg };
        }
        // RFC 7515 §4.1.11: critical extensions that are not understood MUST make the token invalid.
        if (decodedHeader.crit !== undefined) {
            return { status: tokenStatus.invalid, message: msg.signErrMsg };
        }

        switch (true) {
            case options.algorithm && typeof options.algorithm !== 'string':
                return { status: tokenStatus.invalid, message: msg.algErrMsg };
            case options.audience && !Array.isArray(options.audience) && typeof options.audience !== 'string':
                return { status: tokenStatus.invalid, message: msg.audTypeErrMsg };
            case options.subject && typeof options.subject !== 'string':
                return { status: tokenStatus.invalid, message: msg.subjErrMsg };
            case options.issuer && typeof options.issuer !== 'string':
                return { status: tokenStatus.invalid, message: msg.issTypeErrMsg };
            case options.jwtId && typeof options.jwtId !== 'string':
                return { status: tokenStatus.invalid, message: msg.jwtIdErrMsg };
            case options.maxAge && typeof options.maxAge !== 'string' && typeof options.maxAge !== 'number':
                return { status: tokenStatus.invalid, message: msg.maxAgeTypeErrMsg };
            case options.clockTolerance && typeof options.clockTolerance !== 'number':
                return { status: tokenStatus.invalid, message: msg.clockTolErrMsg };
            case options.clockTimestamp && typeof options.clockTimestamp !== 'number':
                return { status: tokenStatus.invalid, message: msg.clockTimeErrMsg };
            case options.allowInsecureKeySizes && typeof options.allowInsecureKeySizes !== 'boolean':
                return { status: tokenStatus.invalid, message: msg.allowInsecKeyErrMsg };
            case options.allowInvalidAsymmetricKeyTypes && typeof options.allowInvalidAsymmetricKeyTypes !== 'boolean':
                return { status: tokenStatus.invalid, message: msg.allowInvAsyErrMsg };
            case options.requiredClaims !== undefined && (!Array.isArray(options.requiredClaims) || options.requiredClaims.some((claim: unknown) => typeof claim !== 'string')):
                return { status: tokenStatus.invalid, message: msg.requiredClaimsTypeErrMsg };
        }

        if (!signatureMatches(`${headerB64}.${payloadB64}`, signature, secretKey, decodedHeader.alg as string, signAlgorithm, options)) {
            return { status: tokenStatus.invalid, message: msg.signErrMsg };
        }

        const currentTimestamp: number = typeof options.clockTimestamp === "number" ? options.clockTimestamp : Math.floor(Date.now() / 1000);
        const clockTolerance: number = typeof options.clockTolerance === "number" ? options.clockTolerance : 0;

        // exp / nbf are ALWAYS enforced (without a clockTolerance, `exp + undefined` was NaN and nothing ever expired)
        if (payload.exp !== undefined && (!isFiniteNumber(payload.exp) || currentTimestamp >= payload.exp + clockTolerance)) {
            return { status: tokenStatus.expired, payload, message: msg.tokenExpiresErrMsg };
        }

        if (payload.nbf !== undefined && (!isFiniteNumber(payload.nbf) || currentTimestamp < payload.nbf - clockTolerance)) {
            return { status: tokenStatus.invalid, message: msg.tokenInactivatedErrMsg };
        }

        // a token without exp is valid forever: refused when requireExp is set
        if (options.requireExp === true && !isFiniteNumber(payload.exp)) {
            return { status: tokenStatus.invalid, message: msg.expRequiredErrMsg };
        }

        if (options.requiredClaims && options.requiredClaims.some((claim: string) => payload[claim] === undefined || payload[claim] === null)) {
            return { status: tokenStatus.invalid, message: msg.requiredClaimsErrMsg };
        }

        if (options.audience && !this.validateAudience(payload.aud, options.audience)) {
            return { status: tokenStatus.invalid, message: msg.audErrMsg };
        }

        if (options.subject && payload.sub !== options.subject) {
            return { status: tokenStatus.invalid, message: msg.subjErrMsg };
        }

        if (options.issuer && payload.iss !== options.issuer) {
            return { status: tokenStatus.invalid, message: msg.issInvErrMsg };
        }

        if (options.jwtId && payload.jti !== options.jwtId) {
            return { status: tokenStatus.invalid, message: msg.jwtIdInvErrMsg };
        }

        // maxAge cannot be enforced without a numeric iat: such a token is refused (it used to pass, NaN > x being false).
        if (options.maxAge && (!isFiniteNumber(payload.iat) || (currentTimestamp - payload.iat) > this.toSeconds(options.maxAge))) {
            return { status: tokenStatus.invalid, message: msg.tokenMaxErrMsg };
        }

        return { status: tokenStatus.valid, payload };
    }


    /**
     *
     * @param token
     * @param privateSecretKey
     * @param publicSecretKey
     * @param headerAlgorithm
     * @param signAlgorithm
     * @param signOptions
     * @param verifyOptions
     * @param expiresTime
     * @param refreshOptions
     *
     * Return a new token when the generated token is expires.
     * Only an EXPIRED token whose signature is valid AND whose other claims (nbf, aud, sub, iss, jti, maxAge,
     * requireExp, requiredClaims) pass `verifyOptions` is refreshed, and only:
     * - within `refreshOptions.maxRefreshAfterExpiry` after its `exp` (default: the token's own lifetime, at most
     *   7 days) — any expired token used to be convertible forever into a valid one;
     * - before `orig_iat + refreshOptions.maxLifetime` (default 30 days). `orig_iat` is the `iat` of the first token of
     *   the chain and is kept in every refreshed token; a token without `orig_iat` nor `iat` is never refreshed.
     * The new token expires at `signOptions.expiresIn` from now if set, else at `expiresTime` (absolute, seconds since
     * epoch), else in 1 hour — and never after `orig_iat + maxLifetime`.
     */
    static refreshToken(token: string, privateSecretKey: string, publicSecretKey: string, headerAlgorithm: AlgorithmType,
                        signAlgorithm: HashAlgorithmType, signOptions: SignOptions, verifyOptions: VerifyOptions,
                        expiresTime?: number | undefined, refreshOptions?: RefreshOptions): string | null {
        const verificationResult: VerifyResult = this.verify(token, publicSecretKey, signAlgorithm, verifyOptions);

        if (verificationResult.status !== tokenStatus.expired) {
            return null;
        }
        const payload: VerifyDecodePayload | undefined = verificationResult.payload;
        if (!payload || !isFiniteNumber(payload.exp)) {
            return null;
        }
        // The expiry check short-circuits the other claim checks: re-run them as of just before expiry.
        const claimsCheck: VerifyResult = this.verify(token, publicSecretKey, signAlgorithm, {
            ...(verifyOptions || {}),
            clockTimestamp: payload.exp - 1,
            clockTolerance: 0,
        });
        if (claimsCheck.status !== tokenStatus.valid) {
            return null;
        }

        const now: number = typeof verifyOptions?.clockTimestamp === "number" ? verifyOptions.clockTimestamp : Math.floor(Date.now() / 1000);
        const originalIssuedAt: unknown = payload.orig_iat ?? payload.iat;
        if (!isFiniteNumber(originalIssuedAt)) {
            return null;
        }

        const ownLifetime: number | null = isFiniteNumber(payload.iat) && payload.exp > payload.iat ? payload.exp - payload.iat : null;
        const graceWindow: number = refreshOptions?.maxRefreshAfterExpiry !== undefined
            ? this.toSeconds(refreshOptions.maxRefreshAfterExpiry)
            : Math.min(ownLifetime ?? DEFAULT_MAX_REFRESH_AFTER_EXPIRY, DEFAULT_MAX_REFRESH_AFTER_EXPIRY);
        if (!isFiniteNumber(graceWindow) || now > payload.exp + graceWindow) {
            return null;
        }

        const maxLifetime: number = refreshOptions?.maxLifetime !== undefined ? this.toSeconds(refreshOptions.maxLifetime) : DEFAULT_MAX_LIFETIME;
        const chainEnd: number = originalIssuedAt + maxLifetime;
        if (!isFiniteNumber(chainEnd) || now >= chainEnd) {
            return null;
        }

        const { expiresIn, ...otherSignOptions } = signOptions || {};
        const requestedExp: number = expiresIn
            ? now + this.toSeconds(expiresIn)
            : isFiniteNumber(expiresTime) ? expiresTime : now + (60 * 60); // 1 hour
        delete payload.exp;
        payload.orig_iat = originalIssuedAt;
        payload.exp = Math.min(requestedExp, chainEnd);
        return this.sign(payload, privateSecretKey, headerAlgorithm, signAlgorithm, otherSignOptions);
    }

    /**
     * A new opaque refresh token for `userId`: `token` (in clear) goes to the client, `hashedToken` (its SHA-256) is
     * the only value to store — `hashedToken` used to hold the token itself, so a leaked table gave usable tokens.
     *
     * @param userId
     */
    static generateStoredRefreshToken(userId: string): StoredRefreshToken {
        const expiresIn: Date | Object = this.defineExpiresTokenHour(1);
        const token: string = this.generateRandomToken(156);
        return {
            userId: userId,
            token: token,
            hashedToken: this.hashRefreshToken(token),
            expiresToken: expiresIn,
            createdAt: new Date(Date.now()),
        };
    }

    /**
     * SHA-256 (hex) of a refresh token, to compare a received token with the stored `hashedToken`.
     *
     * @param token
     */
    static hashRefreshToken(token: string): string {
        return createHash("sha256").update(String(token), "utf8").digest("hex");
    }

    /**
     *
     * @param length
     * @private
     */
    private static generateRandomToken(length: number): string {
       const charString: string = charset;
       let random: string = "";
       for (let i = 0, n = charString.length; i < length; ++i) {
           random += charString.charAt(randomInt(n));
       }
       return random;
    }

    static defineExpiresTokenHour(hours: number, date: Date= new Date()): Date | Object {
        if (typeof hours !== 'number') {
            return { errorMessage: "INVALID_ARGUMENTS", message: "A hours is an invalid argument" }
        }
        if (!(date instanceof Date)) {
            return { errorMessage: "INVALID_ARGUMENTS", message: "A date is an invalid argument." }
        }

        date.setHours(date.getHours() + hours);
        return date;
    }
}