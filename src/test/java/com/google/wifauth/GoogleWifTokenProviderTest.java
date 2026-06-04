package com.google.wifauth;

import com.google.auth.oauth2.GoogleCredentials;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

public class GoogleWifTokenProviderTest {

    @Test
    public void testGetIdToken_failsIfNotIdTokenProvider() {
        // Create credentials that do not implement IdTokenProvider
        GoogleCredentials credentials = mock(GoogleCredentials.class);
        GoogleWifTokenProvider provider = new GoogleWifTokenProvider(credentials);

        Exception exception = assertThrows(IllegalStateException.class, () -> 
                provider.getIdToken("https://my-service"));
        
        assertTrue(exception.getMessage().contains("do not support generating ID tokens"));
    }
}
