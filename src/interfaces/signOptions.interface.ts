import {JwtHeader} from "./jwtHeader.interface";
import {AlgorithmType} from "../types/algorithm.type";

export interface SignOptionsInterface {
    algorithm?: AlgorithmType;
    expiresIn?: string | number;
    notBefore?: string | number;
    audience?: string | string[];
    subject?: string;
    issuer?: string;
    jwtId?: string;
    mutatePayload?: boolean;
    noTimestamp?: boolean;
    header?: JwtHeader;
    encoding?: string;
    allowInsecureKeySizes?: boolean;
    allowInvalidAsymmetricKeyTypes?: boolean;
    /**
     * compute the HS* HMAC with the `signAlgorithm` argument instead of the digest named by `alg` (see
     * VerifyOptions.legacyHmacHash). Only for a migration: such tokens are not interoperable.
     */
    legacyHmacHash?: boolean;
}