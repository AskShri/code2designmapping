package fx;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/web")
public class WebPage {
    @GetMapping("/page")
    public String page() { return "page"; }
}
