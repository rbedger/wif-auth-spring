package com.google.wifauth;

public interface WifTokenValidator {
    /**
     * Validates the given JWT string.
     *
     * @param token the JWT string (excluding the 'Bearer ' prefix)
     * @throws Exception if validation fails (e.g., expired token, bad signature, mismatching claims)
     */
    void validateToken(String token) throws Exception;
}
