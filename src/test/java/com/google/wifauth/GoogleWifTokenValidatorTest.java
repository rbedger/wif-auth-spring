package com.google.wifauth;

import com.google.auth.oauth2.TokenVerifier;
import com.google.api.client.json.webtoken.JsonWebSignature;
import com.google.api.client.json.webtoken.JsonWebToken.Payload;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

public class GoogleWifTokenValidatorTest {

    private WifAuthProperties properties;
    private TokenVerifier tokenVerifier;
    private GoogleWifTokenValidator validator;

    @BeforeEach
    public void setUp() {
        properties = new WifAuthProperties();
        properties.setExpectedAudience("https://sample-service.local");
        properties.setExpectedSub("12345");
        tokenVerifier = mock(TokenVerifier.class);
        validator = new GoogleWifTokenValidator(properties, tokenVerifier);
    }

    @Test
    public void testValidateToken_success() throws Exception {
        JsonWebSignature jws = mock(JsonWebSignature.class);
        Payload payload = mock(Payload.class);
        when(payload.getSubject()).thenReturn("12345");
        when(jws.getPayload()).thenReturn(payload);
        when(tokenVerifier.verify("good-token")).thenReturn(jws);

        assertDoesNotThrow(() -> validator.validateToken("good-token"));
    }

    @Test
    public void testValidateToken_wrongSubject() throws Exception {
        JsonWebSignature jws = mock(JsonWebSignature.class);
        Payload payload = mock(Payload.class);
        when(payload.getSubject()).thenReturn("wrong-sub");
        when(jws.getPayload()).thenReturn(payload);
        when(tokenVerifier.verify("bad-sub-token")).thenReturn(jws);

        Exception exception = assertThrows(IllegalArgumentException.class, 
                () -> validator.validateToken("bad-sub-token"));
        assertTrue(exception.getMessage().contains("Token subject claim mismatch"));
    }

    @Test
    public void testValidateToken_verifierThrows() throws Exception {
        when(tokenVerifier.verify("invalid-token")).thenThrow(new IllegalArgumentException("Invalid signature"));

        assertThrows(Exception.class, () -> validator.validateToken("invalid-token"));
    }
}
