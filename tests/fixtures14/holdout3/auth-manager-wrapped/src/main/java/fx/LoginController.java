package fx;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.authentication.builders.AuthenticationManagerBuilder;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api")
public class LoginController {
    private final AuthenticationManagerBuilder authenticationManagerBuilder;
    public LoginController(AuthenticationManagerBuilder authenticationManagerBuilder) { this.authenticationManagerBuilder = authenticationManagerBuilder; }
    @PostMapping("/login")
    public String login(@RequestParam String name, @RequestParam String password) {
        UsernamePasswordAuthenticationToken t = new UsernamePasswordAuthenticationToken(name, password);
        Authentication authentication = authenticationManagerBuilder
            .getObject()
            .authenticate(t);
        return authentication.getName();
    }
}
