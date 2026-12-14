package fx;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class LoginController {
    private final TokenGate authenticationManager;

    public LoginController(TokenGate authenticationManager) {
        this.authenticationManager = authenticationManager;
    }

    @PostMapping("/login")
    public String login(@RequestParam String name, @RequestParam String password) {
        var authentication = authenticationManager.authenticate(name);
        return authentication;
    }
}
