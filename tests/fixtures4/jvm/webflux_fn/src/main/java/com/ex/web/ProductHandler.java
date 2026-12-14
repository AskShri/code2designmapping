package com.ex.web;

import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.server.ServerRequest;
import org.springframework.web.reactive.function.server.ServerResponse;
import reactor.core.publisher.Mono;

@Component
public class ProductHandler {
    private final JdbcTemplate jdbc;

    public ProductHandler(JdbcTemplate jdbc) { this.jdbc = jdbc; }

    public Mono<ServerResponse> list(ServerRequest r) {
        return ServerResponse.ok().bodyValue(jdbc.queryForList("SELECT * FROM products"));
    }

    public Mono<ServerResponse> create(ServerRequest r) {
        jdbc.update("INSERT INTO products(name) VALUES (?)", "x");
        return ServerResponse.ok().build();
    }

    public Mono<ServerResponse> order(ServerRequest r) { return ServerResponse.ok().build(); }
}
