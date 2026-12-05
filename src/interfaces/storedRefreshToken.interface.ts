export interface StoredRefreshTokenInterface {
    userId: string;
    /** the opaque refresh token, in clear: give it to the client, never store it. */
    token: string;
    /** SHA-256 (hex) of `token`: the only value to store (compare with JWToken.hashRefreshToken(received)). */
    hashedToken: string;
    expiresToken: Date | Object;
    createdAt: Date;
}
