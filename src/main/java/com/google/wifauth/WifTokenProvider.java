package com.google.wifauth;

public interface WifTokenProvider {
    /**
     * Retrieves a WIF JWT (OpenID Connect ID Token) for the target audience.
     *
     * @param audience the target service identifier (e.g., scheme and host)
     * @return the signed ID token value
     * @throws Exception if fetching the token fails
     */
    String getIdToken(String audience) throws Exception;
}
