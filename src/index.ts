import {JWToken} from "./core/generateJWT.core";
import type {AlgorithmType as Algorithm} from "./types/algorithm.type";
import type {HashAlgorithmType as HashAlgorithm} from "./types/hashAlgorithm.type";
import type {VerifyAccessTokenInterface as VerifyAccessToken} from "./interfaces/VerifyAccessTokenInterface";
import type {VerifyOptionsInterface as VerifyOptions} from "./interfaces/verifyOptions.interface";
import type {SignOptionsInterface as SignOptions} from "./interfaces/signOptions.interface";
import type {VerifyDecodePayloadInterface as VerifyDecodePayload} from "./interfaces/VerifyDecodePayload.interface";
import type {JwtInterface} from "./interfaces/jwt.interface";
import type {JwtHeader} from "./interfaces/jwtHeader.interface";
import type {JwtPayload} from "./interfaces/jwtPayload.interface";


export {
    JWToken
}

export type {
    Algorithm,
    HashAlgorithm,
    VerifyAccessToken,
    VerifyOptions,
    SignOptions,
    VerifyDecodePayload,
    JwtInterface,
    JwtHeader,
    JwtPayload
}
