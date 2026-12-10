package demo;

import org.springframework.web.bind.annotation.*;

@RestController
public class ThingController {
  // ":verb" after a literal segment (Google-style custom method) is not a parameter
  @PostMapping("/v1/things:batchDelete")
  public String batchDelete() { return "deleted"; }

  @GetMapping("/v1/things-export")
  public String export() { return "export"; }
}
