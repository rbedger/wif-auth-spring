package com.google.wifauth;

import org.springframework.http.HttpHeaders;
import org.springframework.web.reactive.function.client.ClientRequest;
import org.springframework.web.reactive.function.client.ClientResponse;
import org.springframework.web.reactive.function.client.ExchangeFilterFunction;
import org.springframework.web.reactive.function.client.ExchangeFunction;
import reactor.core.publisher.Mono;
import java.net.URI;

public class WifWebClientFilterFunction implements ExchangeFilterFunction {

    private final WifTokenProvider tokenProvider;

    public WifWebClientFilterFunction(WifTokenProvider tokenProvider) {
        this.tokenProvider = tokenProvider;
    }

    @Override
    public Mono<ClientResponse> filter(ClientRequest request, ExchangeFunction next) {
        // If Authorization header is already present, do not overwrite it
        if (request.headers().containsKey(HttpHeaders.AUTHORIZATION)) {
            return next.exchange(request);
        }

        URI uri = request.url();
        if (uri == null || uri.getScheme() == null || uri.getAuthority() == null) {
            return next.exchange(request);
        }

        // The audience will be the scheme and host of the target service (including port if specified)
        String audience = uri.getScheme() + "://" + uri.getAuthority();

        return Mono.fromCallable(() -> tokenProvider.getIdToken(audience))
                .map(token -> ClientRequest.from(request)
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                        .build())
                .flatMap(next::exchange)
                .onErrorMap(e -> new RuntimeException("Failed to generate WIF token for audience: " + audience, e));
    }
}
