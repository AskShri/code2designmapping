package fx;

import static org.springframework.security.config.Customizer.withDefaults;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http.authorizeHttpRequests(authz -> authz.requestMatchers("/api/**").authenticated())
            .oauth2ResourceServer(oauth2 -> oauth2.jwt(withDefaults()));
        http.oauth2ResourceServer(oauth2 ->
            oauth2.protectedResourceMetadata(metadata ->
                metadata.protectedResourceMetadataCustomizer(builder -> builder.tlsClientCertificateBoundAccessTokens(false))
            )
        );
        return http.build();
    }
}
