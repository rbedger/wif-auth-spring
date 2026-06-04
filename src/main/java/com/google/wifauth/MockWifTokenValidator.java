package com.google.wifauth;

public class MockWifTokenValidator implements WifTokenValidator {

    private final WifAuthProperties properties;

    public MockWifTokenValidator(WifAuthProperties properties) {
        this.properties = properties;
    }

    @Override
    public void validateToken(String token) throws Exception {
        String expectedToken = "mock-wif-jwt-token-for-" + properties.getExpectedAudience();
        if (!expectedToken.equals(token)) {
            throw new IllegalArgumentException("Invalid mock token. Expected: " 
                    + expectedToken + ", but was: " + token);
        }
    }
}
