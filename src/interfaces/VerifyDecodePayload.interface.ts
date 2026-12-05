export interface VerifyDecodePayloadInterface {
    exp?: number;
    nbf?: number;
    iat?: number;
    orig_iat?: number;
    [key: string]: any;
}