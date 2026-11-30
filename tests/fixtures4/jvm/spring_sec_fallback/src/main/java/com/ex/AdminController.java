package com.ex;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("/admin")
public class AdminController {
    @GetMapping("/stats")
    public String stats() { return "ok"; }
}
