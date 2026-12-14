package demo;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/files")
public class FileController {
  // catch-all parameter (Spring PathPattern; ASP.NET uses the same {*name} and {**name})
  @GetMapping("/{*path}")
  public String get(@PathVariable String path) { return path; }

  // constraint with its own braces
  @GetMapping("/code/{code:[A-Z]{3}}")
  public String code(@PathVariable String code) { return code; }
}
