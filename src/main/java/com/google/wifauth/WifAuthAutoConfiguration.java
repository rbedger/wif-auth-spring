package com.google.wifauth;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.WebClient;
import org.springframework.web.servlet.config.annotation.InterceptorRegistry;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import java.io.IOException;

@AutoConfiguration
@EnableConfigurationProperties(WifAuthProperties.class)
@ConditionalOnProperty(name = "wif.auth.enabled", havingValue = "true", matchIfMissing = true)
public class WifAuthAutoConfiguration {

    // --- Provider and Validator Beans ---

    @Bean
    @ConditionalOnProperty(name = "wif.auth.mock-mode", havingValue = "false", matchIfMissing = true)
    public WifTokenProvider googleWifTokenProvider() throws IOException {
        return new GoogleWifTokenProvider();
    }

    @Bean
    @ConditionalOnProperty(name = "wif.auth.mock-mode", havingValue = "true")
    public WifTokenProvider mockWifTokenProvider() {
        return new MockWifTokenProvider();
    }

    @Bean
    @ConditionalOnProperty(name = "wif.auth.mock-mode", havingValue = "false", matchIfMissing = true)
    public WifTokenValidator googleWifTokenValidator(WifAuthProperties properties) {
        return new GoogleWifTokenValidator(properties);
    }

    @Bean
    @ConditionalOnProperty(name = "wif.auth.mock-mode", havingValue = "true")
    public WifTokenValidator mockWifTokenValidator(WifAuthProperties properties) {
        return new MockWifTokenValidator(properties);
    }

    // --- Incoming Request Security (Servlet Web Application) ---

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    public static class WifServletSecurityConfiguration {

        @Bean
        public WifAuthenticationFilter wifAuthenticationFilter(WifTokenValidator tokenValidator) {
            return new WifAuthenticationFilter(tokenValidator);
        }

        @Bean
        public FilterRegistrationBean<WifAuthenticationFilter> wifAuthenticationFilterRegistration(
                WifAuthenticationFilter filter, WifAuthProperties properties) {
            FilterRegistrationBean<WifAuthenticationFilter> registration = new FilterRegistrationBean<>(filter);
            registration.setEnabled(properties.isRegisterFilter());
            registration.setUrlPatterns(properties.getUrlPatterns());
            // Ensure the filter runs early in the chain
            registration.setOrder(1);
            return registration;
        }

        @Bean
        public WifAuthenticationInterceptor wifAuthenticationInterceptor(WifTokenValidator tokenValidator) {
            return new WifAuthenticationInterceptor(tokenValidator);
        }

        @Bean
        public WebMvcConfigurer wifWebMvcConfigurer(WifAuthenticationInterceptor interceptor) {
            return new WebMvcConfigurer() {
                @Override
                public void addInterceptors(InterceptorRegistry registry) {
                    registry.addInterceptor(interceptor);
                }
            };
        }
    }

    // --- Outgoing Request WebClient Configuration ---

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(ExchangeFilterFunction.class)
    public static class WifWebClientConfiguration {

        @Bean
        public WifWebClientFilterFunction wifWebClientFilterFunction(WifTokenProvider tokenProvider) {
            return new WifWebClientFilterFunction(tokenProvider);
        }

        @Bean("wifAuthWebClientBuilder")
        public WebClient.Builder wifAuthWebClientBuilder(WifWebClientFilterFunction filterFunction) {
            return WebClient.builder().filter(filterFunction);
        }

        @Bean("wifAuthWebClient")
        public WebClient wifAuthWebClient(WebClient.Builder wifAuthWebClientBuilder) {
            return wifAuthWebClientBuilder.build();
        }
    }
}
