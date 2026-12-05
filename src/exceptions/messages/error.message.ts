export class ErrorMessage {
    static algTypeErrTitle: string = "Algorithm type error";
    static algTypeErrName: string = "algorithm mismatch";
    static algTypeErrMsg: string = "The algorithm type provided do not correspond to algorithm header";

    static algErrTitle: string = "Algorithm error";
    static algErrName: string = "algorithm error";
    static algErrMsg: string = "The algorithm type provided is not allow.";

    static audTypeErrTitle: string = "Audience type error";
    static audTypeErrName: string = "audience error";
    static audTypeErrMsg: string = "The audience type provided is invalid";

    static audErrTitle: string = "Audience error";
    static audErrName: string = "audience error occur";
    static audErrMsg: string = "The audience provided is invalid";

    static subjErrTitle: string = "Subject type error";
    static subjErrName: string = "subject error";
    static subjErrMsg: string = "The subject type provided is invalid";

    static issTypeErrTitle: string = "The issuer type provided is invalid";
    static issTypeErrName: string = "The issuer type provided is invalid";
    static issTypeErrMsg: string = "The issuer type provided is invalid";

    static jwtIdErrTitle: string = "JWT ID type Error";
    static jwtIdErrName: string = "JWT ID error";
    static jwtIdErrMsg: string = "The JWT ID type provided is invalid";

    static maxAgeTypeErrTitle: string = "The maxAge type provided is invalid";
    static maxAgeTypeErrName: string = "The maxAge type provided is invalid";
    static maxAgeTypeErrMsg: string = "The maxAge type provided is invalid";

    static clockTolErrTitle: string = "ClockTolerance type error";
    static clockTolErrName: string = "clockTolerance error";
    static clockTolErrMsg: string = "The clockTolerance type provided is invalid";

    static clockTimeErrTitle: string = "ClockTimestamp type error";
    static clockTimeErrName: string = "clockTimestamp error";
    static clockTimeErrMsg: string = "The clockTimestamp type provided is invalid";

    static allowInsecKeyErrTitle: string = "AllowInsecureKeySizes type error";
    static allowInsecKeyErrName: string = "allowInsecureKeySizes error";
    static allowInsecKeyErrMsg: string = "The allowInsecureKeySizes type provided is invalid";

    static allowInvAsyErrTitle: string = "AllowInvalidAsymmetricKeyTypes type error";
    static allowInvAsyErrName: string = "allowInvalidAsymmetricKeyTypes error";
    static allowInvAsyErrMsg: string = "The allowInvalidAsymmetricKeyTypes type provided is invalid";

    static signErrTitle: string = "Signature error";
    static signErrName: string = "Invalid signature";
    static signErrMsg: string = "The signature provided is not valid";

    static tokenExpiresErrTitle: string = "Token expired";
    static tokenExpiresName: string = "expired";
    static tokenExpiresErrMsg: string = "The token provided is expired";

    static expRequiredErrMsg: string = "The token provided has no expiration time";
    static requiredClaimsErrMsg: string = "The token provided lacks a required claim";
    static requiredClaimsTypeErrMsg: string = "The requiredClaims type provided is invalid";

    static tokenInactivatedErrTitle: string = "Token Inactivated";
    static tokenInactivatedErrName: string = "inactivated";
    static tokenInactivatedErrMsg: string = "The token provided is not yet active";

    static issInvErrTitle: string = "Issuer error";
    static issInvErrName: string = "issuer invalid";
    static issInvErrMsg: string = "The issuer provided is invalid";

    static jwtIdInvErrTitle: string = "JWT ID error";
    static jwtIdInvErrName: string = "Invalid JWT ID";
    static jwtIdInvErrMsg: string = "The JWT ID provided is invalid";

    static tokenMaxErrTitle: string = "Token max age error";
    static tokenMaxErrName: string = "token max age exceeded";
    static tokenMaxErrMsg: string = "The Token max age provided is exceeded";

    static timeFormatErrTitle: string = "Time format error";
    static timeFormatErrName: string = "time format invalid";
    static timeFormatErrMsg: string = "The time format provided is invalid";

    static timeUnitErrTitle: string = "Time unit error";
    static timeUnitErrName: string = "time unit invalid";
    static timeUnitErrMsg: string = "The time unit provided is invalid";
}