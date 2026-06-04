package com.google.wifauth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.web.method.HandlerMethod;
import org.springframework.web.servlet.HandlerInterceptor;
import java.io.IOException;

public class WifAuthenticationInterceptor implements HandlerInterceptor {

    private final WifTokenValidator tokenValidator;

    public WifAuthenticationInterceptor(WifTokenValidator tokenValidator) {
        this.tokenValidator = tokenValidator;
    }

    @Override
    public boolean preHandle(HttpServletRequest request, HttpServletResponse response, Object handler) throws Exception {
        if (!(handler instanceof HandlerMethod)) {
            return true;
        }

        HandlerMethod handlerMethod = (HandlerMethod) handler;
        boolean isSecured = handlerMethod.hasMethodAnnotation(WifSecured.class)
                || handlerMethod.getBeanType().isAnnotationPresent(WifSecured.class);

        if (!isSecured) {
            return true;
        }

        String authHeader = request.getHeader(HttpHeaders.AUTHORIZATION);
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            sendUnauthorized(response, "Missing or invalid Authorization header. Expected Bearer token.");
            return false;
        }

        String token = authHeader.substring(7);
        try {
            tokenValidator.validateToken(token);
        } catch (Exception e) {
            sendUnauthorized(response, "Token validation failed: " + e.getMessage());
            return false;
        }

        return true;
    }

    private void sendUnauthorized(HttpServletResponse response, String message) throws IOException {
        response.setStatus(HttpServletResponse.SC_UNAUTHORIZED);
        response.setContentType(MediaType.APPLICATION_JSON_VALUE);
        response.getWriter().write(String.format("{\"error\":\"Unauthorized\",\"message\":\"%s\"}", message));
    }
}
