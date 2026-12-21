package com.ex.web;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.reactive.function.server.RouterFunction;
import org.springframework.web.reactive.function.server.RouterFunctions;
import org.springframework.web.reactive.function.server.ServerResponse;
import static org.springframework.web.reactive.function.server.RouterFunctions.route;
import static org.springframework.web.reactive.function.server.RequestPredicates.*;

@Configuration
public class Routes {
    @Bean
    RouterFunction<ServerResponse> productRoutes(ProductHandler h) {
        return route(GET("/public/products"), h::list)
            .andRoute(POST("/public/products"), h::create);
    }

    @Bean
    RouterFunction<ServerResponse> orderRoutes(ProductHandler h) {
        return RouterFunctions.route()
            .GET("/orders/{id}", h::order)
            .build();
    }
}
