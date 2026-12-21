package fx;

import static org.springframework.security.config.Customizer.withDefaults;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authz -> authz.requestMatchers("/api/public/**").permitAll().requestMatchers("/api/**").authenticated())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(withDefaults()));
        return http.build();
    }

    @Bean
    public JwtDecoder jwtDecoder(TokenChecker checker) {
        NimbusJwtDecoder delegate = NimbusJwtDecoder.withJwkSetUri("https://issuer.invalid/jwks").build();
        JwtDecoder decoder = token -> {
            Jwt jwt = delegate.decode(token);
            return checker.check(jwt);
        };
        return decoder;
    }
}
