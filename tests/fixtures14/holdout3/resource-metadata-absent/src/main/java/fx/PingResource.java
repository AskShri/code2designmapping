package fx;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class PingResource {
    @GetMapping("/things")
    public String things() {
        return "ok";
    }
}
