package fx;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/api")
public class LoginController {
    @GetMapping("/things")
    public String things() { return "x"; }
}
