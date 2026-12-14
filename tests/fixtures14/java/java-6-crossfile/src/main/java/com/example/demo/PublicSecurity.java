package com.example.demo;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class PublicSecurity {
    @Bean
    @Order(1)
    public SecurityFilterChain pagesChain(HttpSecurity http) throws Exception {
        http.securityMatcher("/pages/**").authorizeHttpRequests(a -> a.anyRequest().permitAll());
        return http.build();
    }
}
