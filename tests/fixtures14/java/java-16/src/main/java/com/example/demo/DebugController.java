package com.example.demo;
import org.springframework.context.annotation.Profile;
import org.springframework.web.bind.annotation.*;
@RestController
@Profile("dev")
public class DebugController {
    @GetMapping("/debug/dump")
    public String dump() { return "x"; }
}
