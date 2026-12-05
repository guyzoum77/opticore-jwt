export interface RefreshOptionsInterface {
    /**
     * how long after its `exp` an expired token can still be refreshed (`"15m"`, `"7d"`, seconds…). Defaults to the
     * token's own lifetime (`exp - iat`), at most 7 days; 7 days when the token has no `iat`.
     */
    maxRefreshAfterExpiry?: string | number;
    /**
     * absolute lifetime of a chain of refreshed tokens, counted from `orig_iat` (the `iat` of the first token, kept in
     * every refreshed token). Past it the token is not refreshed, and a refreshed token never expires after it.
     * Defaults to 30 days.
     */
    maxLifetime?: string | number;
}
