package com.google.wifauth;

public class MockWifTokenProvider implements WifTokenProvider {

    private final String mockTokenPrefix;

    public MockWifTokenProvider() {
        this.mockTokenPrefix = "mock-wif-jwt-token-for-";
    }

    public MockWifTokenProvider(String mockTokenPrefix) {
        this.mockTokenPrefix = mockTokenPrefix;
    }

    @Override
    public String getIdToken(String audience) {
        return mockTokenPrefix + audience;
    }
}
