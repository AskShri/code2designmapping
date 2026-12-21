package com.example.demo;
import org.springframework.context.annotation.*;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    @Order(1)
    public SecurityFilterChain apiChain(HttpSecurity http) throws Exception {
        http.requestMatchers(m -> m.antMatchers("/api/**"))
            .authorizeRequests(a -> a.anyRequest().authenticated());
        return http.build();
    }
    @Bean
    @Order(2)
    public SecurityFilterChain webChain(HttpSecurity http) throws Exception {
        http.authorizeRequests(a -> a.anyRequest().permitAll());
        return http.build();
    }
}
