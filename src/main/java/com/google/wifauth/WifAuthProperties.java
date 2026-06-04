package com.google.wifauth;

import org.springframework.boot.context.properties.ConfigurationProperties;
import java.util.List;

@ConfigurationProperties(prefix = "wif.auth")
public class WifAuthProperties {

    private boolean enabled = true;
    private String expectedAudience = "https://sample-service.local";
    private String expectedSub = "104278453412589";
    private String issuer = "https://accounts.google.com";
    private boolean mockMode = false;
    private boolean registerFilter = true;
    private List<String> urlPatterns = List.of("/*");

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public String getExpectedAudience() {
        return expectedAudience;
    }

    public void setExpectedAudience(String expectedAudience) {
        this.expectedAudience = expectedAudience;
    }

    public String getExpectedSub() {
        return expectedSub;
    }

    public void setExpectedSub(String expectedSub) {
        this.expectedSub = expectedSub;
    }

    public String getIssuer() {
        return issuer;
    }

    public void setIssuer(String issuer) {
        this.issuer = issuer;
    }

    public boolean isMockMode() {
        return mockMode;
    }

    public void setMockMode(boolean mockMode) {
        this.mockMode = mockMode;
    }

    public boolean isRegisterFilter() {
        return registerFilter;
    }

    public void setRegisterFilter(boolean registerFilter) {
        this.registerFilter = registerFilter;
    }

    public List<String> getUrlPatterns() {
        return urlPatterns;
    }

    public void setUrlPatterns(List<String> urlPatterns) {
        this.urlPatterns = urlPatterns;
    }
}
