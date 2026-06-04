package com.google.wifauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.method.HandlerMethod;
import java.lang.reflect.Method;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

public class WifAuthenticationInterceptorTest {

    private WifTokenValidator tokenValidator;
    private WifAuthenticationInterceptor interceptor;

    @BeforeEach
    public void setUp() {
        tokenValidator = mock(WifTokenValidator.class);
        interceptor = new WifAuthenticationInterceptor(tokenValidator);
    }

    // Dummy controllers for testing HandlerMethod annotations
    @WifSecured
    static class SecuredController {
        public void securedMethod() {}
        public void anotherMethod() {}
    }

    static class MixedController {
        @WifSecured
        public void securedMethod() {}
        public void unsecuredMethod() {}
    }

    @Test
    public void testInterceptor_unsecuredEndpoint_passesWithoutHeader() throws Exception {
        MixedController controller = new MixedController();
        Method method = MixedController.class.getMethod("unsecuredMethod");
        HandlerMethod handler = new HandlerMethod(controller, method);

        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, handler);

        assertTrue(result);
        assertEquals(200, response.getStatus());
        verifyNoInteractions(tokenValidator);
    }

    @Test
    public void testInterceptor_securedMethodEndpoint_missingHeader_blocked() throws Exception {
        MixedController controller = new MixedController();
        Method method = MixedController.class.getMethod("securedMethod");
        HandlerMethod handler = new HandlerMethod(controller, method);

        MockHttpServletRequest request = new MockHttpServletRequest();
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, handler);

        assertFalse(result);
        assertEquals(401, response.getStatus());
        assertTrue(response.getContentAsString().contains("Missing or invalid Authorization header"));
        verifyNoInteractions(tokenValidator);
    }

    @Test
    public void testInterceptor_securedControllerEndpoint_validHeader_passes() throws Exception {
        SecuredController controller = new SecuredController();
        Method method = SecuredController.class.getMethod("anotherMethod");
        HandlerMethod handler = new HandlerMethod(controller, method);

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer valid-token");
        MockHttpServletResponse response = new MockHttpServletResponse();

        boolean result = interceptor.preHandle(request, response, handler);

        assertTrue(result);
        assertEquals(200, response.getStatus());
        verify(tokenValidator).validateToken("valid-token");
    }

    @Test
    public void testInterceptor_securedControllerEndpoint_invalidHeader_blocked() throws Exception {
        SecuredController controller = new SecuredController();
        Method method = SecuredController.class.getMethod("anotherMethod");
        HandlerMethod handler = new HandlerMethod(controller, method);

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.addHeader(HttpHeaders.AUTHORIZATION, "Bearer bad-token");
        MockHttpServletResponse response = new MockHttpServletResponse();

        doThrow(new IllegalArgumentException("Expired")).when(tokenValidator).validateToken("bad-token");

        boolean result = interceptor.preHandle(request, response, handler);

        assertFalse(result);
        assertEquals(401, response.getStatus());
        assertTrue(response.getContentAsString().contains("Token validation failed: Expired"));
    }
}
