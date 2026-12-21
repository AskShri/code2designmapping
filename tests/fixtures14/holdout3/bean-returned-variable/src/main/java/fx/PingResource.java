package fx;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class PingResource {
    @GetMapping("/public/ping")
    public String ping() {
        return "pong";
    }

    @GetMapping("/things")
    public String things() {
        return "ok";
    }
}
