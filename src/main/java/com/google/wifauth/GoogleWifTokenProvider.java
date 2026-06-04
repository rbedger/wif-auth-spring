package com.google.wifauth;

import com.google.auth.oauth2.GoogleCredentials;
import com.google.auth.oauth2.IdTokenCredentials;
import com.google.auth.oauth2.IdTokenProvider;
import java.io.IOException;
import java.util.concurrent.ConcurrentHashMap;

public class GoogleWifTokenProvider implements WifTokenProvider {

    private final ConcurrentHashMap<String, IdTokenCredentials> credentialsCache = new ConcurrentHashMap<>();
    private final GoogleCredentials credentials;

    public GoogleWifTokenProvider() throws IOException {
        this.credentials = GoogleCredentials.getApplicationDefault();
    }

    // Visible for testing / manual wiring
    public GoogleWifTokenProvider(GoogleCredentials credentials) {
        this.credentials = credentials;
    }

    @Override
    public String getIdToken(String audience) throws Exception {
        if (!(credentials instanceof IdTokenProvider)) {
            throw new IllegalStateException(
                "Application Default Credentials do not support generating ID tokens (credentials type: " 
                + credentials.getClass().getName() + " does not implement IdTokenProvider)."
            );
        }

        IdTokenCredentials tokenCreds = credentialsCache.computeIfAbsent(audience, aud -> {
            return IdTokenCredentials.newBuilder()
                    .setIdTokenProvider((IdTokenProvider) credentials)
                    .setTargetAudience(aud)
                    .build();
        });

        tokenCreds.refreshIfExpired();
        if (tokenCreds.getIdToken() == null) {
            throw new IllegalStateException("Failed to obtain ID token value for audience: " + audience);
        }
        return tokenCreds.getIdToken().getTokenValue();
    }
}
