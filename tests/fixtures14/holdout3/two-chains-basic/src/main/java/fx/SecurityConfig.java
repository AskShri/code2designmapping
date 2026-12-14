package fx;
import static org.springframework.security.config.Customizer.withDefaults;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
@Configuration
public class SecurityConfig {
    @Bean @Order(1)
    public SecurityFilterChain admin(HttpSecurity http) throws Exception {
        http.securityMatcher("/admin/**").authorizeHttpRequests(a -> a.anyRequest().authenticated()).httpBasic(withDefaults());
        return http.build();
    }
    @Bean @Order(2)
    public SecurityFilterChain api(HttpSecurity http) throws Exception {
        http.securityMatcher("/api/**").authorizeHttpRequests(a -> a.anyRequest().authenticated()).formLogin(withDefaults());
        return http.build();
    }
}
