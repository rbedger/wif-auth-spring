package com.google.wifauth;

import com.google.auth.oauth2.TokenVerifier;
import com.google.api.client.json.webtoken.JsonWebSignature;

public class GoogleWifTokenValidator implements WifTokenValidator {

    private final TokenVerifier tokenVerifier;
    private final WifAuthProperties properties;

    public GoogleWifTokenValidator(WifAuthProperties properties) {
        this.properties = properties;
        this.tokenVerifier = TokenVerifier.newBuilder()
                .setAudience(properties.getExpectedAudience())
                .setIssuer(properties.getIssuer())
                .build();
    }

    // Visible for testing
    public GoogleWifTokenValidator(WifAuthProperties properties, TokenVerifier tokenVerifier) {
        this.properties = properties;
        this.tokenVerifier = tokenVerifier;
    }

    @Override
    public void validateToken(String token) throws Exception {
        JsonWebSignature jws = tokenVerifier.verify(token);
        if (jws == null || jws.getPayload() == null) {
            throw new IllegalArgumentException("Invalid ID token: token signature or metadata is invalid.");
        }

        String subject = jws.getPayload().getSubject();
        if (!properties.getExpectedSub().equals(subject)) {
            throw new IllegalArgumentException("Token subject claim mismatch. Expected: " 
                    + properties.getExpectedSub() + ", but was: " + subject);
        }
    }
}
