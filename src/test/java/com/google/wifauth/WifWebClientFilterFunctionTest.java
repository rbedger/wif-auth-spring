package com.google.wifauth;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import reactor.core.publisher.Mono;
import reactor.test.StepVerifier;
import java.net.URI;
import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

public class WifWebClientFilterFunctionTest {

    private WifTokenProvider tokenProvider;
    private WifWebClientFilterFunction filterFunction;
    private ExchangeFunction exchangeFunction;

    @BeforeEach
    public void setUp() {
        tokenProvider = mock(WifTokenProvider.class);
        filterFunction = new WifWebClientFilterFunction(tokenProvider);
        exchangeFunction = mock(ExchangeFunction.class);
    }

    @Test
    public void testFilter_injectsBearerToken() throws Exception {
        URI targetUri = new URI("https://my-service.namespace.svc.cluster.local:8080/api/v1/foo");
        ClientRequest request = ClientRequest.create(org.springframework.http.HttpMethod.GET, targetUri).build();
        
        ClientResponse mockResponse = mock(ClientResponse.class);
        when(exchangeFunction.exchange(any(ClientRequest.class))).thenReturn(Mono.just(mockResponse));
        when(tokenProvider.getIdToken("https://my-service.namespace.svc.cluster.local:8080")).thenReturn("my-mock-jwt-token");

        Mono<ClientResponse> result = filterFunction.filter(request, exchangeFunction);

        StepVerifier.create(result)
                .expectNext(mockResponse)
                .verifyComplete();

        // Capture request sent to exchangeFunction
        verify(exchangeFunction).exchange(argThat(req -> {
            String authHeader = req.headers().getFirst(HttpHeaders.AUTHORIZATION);
            return "Bearer my-mock-jwt-token".equals(authHeader);
        }));
    }

    @Test
    public void testFilter_preservesExistingAuthHeader() throws Exception {
        URI targetUri = new URI("https://my-service.namespace.svc.cluster.local:8080/api/v1/foo");
        ClientRequest request = ClientRequest.create(org.springframework.http.HttpMethod.GET, targetUri)
                .header(HttpHeaders.AUTHORIZATION, "Bearer existing-token")
                .build();

        ClientResponse mockResponse = mock(ClientResponse.class);
        when(exchangeFunction.exchange(any(ClientRequest.class))).thenReturn(Mono.just(mockResponse));

        Mono<ClientResponse> result = filterFunction.filter(request, exchangeFunction);

        StepVerifier.create(result)
                .expectNext(mockResponse)
                .verifyComplete();

        verifyNoInteractions(tokenProvider);
        verify(exchangeFunction).exchange(argThat(req -> {
            String authHeader = req.headers().getFirst(HttpHeaders.AUTHORIZATION);
            return "Bearer existing-token".equals(authHeader);
        }));
    }

    @Test
    public void testFilter_tokenProviderFails_propagatesException() throws Exception {
        URI targetUri = new URI("https://my-service.namespace.svc.cluster.local:8080/api/v1/foo");
        ClientRequest request = ClientRequest.create(org.springframework.http.HttpMethod.GET, targetUri).build();

        when(tokenProvider.getIdToken("https://my-service.namespace.svc.cluster.local:8080"))
                .thenThrow(new RuntimeException("Token service offline"));

        Mono<ClientResponse> result = filterFunction.filter(request, exchangeFunction);

        StepVerifier.create(result)
                .expectErrorMatches(throwable -> throwable instanceof RuntimeException 
                        && throwable.getMessage().contains("Failed to generate WIF token for audience")
                        && throwable.getCause().getMessage().contains("Token service offline"))
                .verify();

        verifyNoInteractions(exchangeFunction);
    }
}
