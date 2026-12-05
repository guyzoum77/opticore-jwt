import {AlgorithmType} from "../types/algorithm.type";

export interface VerifyOptionsInterface {
    algorithm?: AlgorithmType;
    audience?: string | string[];
    subject?: string;
    issuer?: string;
    jwtId?: string;
    maxAge?: string | number;
    clockTolerance?: number;
    clockTimestamp?: number;
    allowInsecureKeySizes?: boolean;
    allowInvalidAsymmetricKeyTypes?: boolean;
    /** refuse a token without a numeric `exp` (it would otherwise be valid forever). Defaults to false. */
    requireExp?: boolean;
    /** claims that must be present in the payload (e.g. `["sub", "iat"]`), else the token is INVALID. */
    requiredClaims?: string[];
    /**
     * compute the HS* HMAC with the `signAlgorithm` argument instead of the digest named by `alg` (HS256 = SHA-256,
     * HS384 = SHA-384, HS512 = SHA-512, RFC 7518 §3.2). Only to keep verifying tokens issued by earlier versions with a
     * mismatching digest (e.g. HS256 + sha3-512) during a migration.
     */
    legacyHmacHash?: boolean;
}