package com.example.demo;
import org.springframework.web.bind.annotation.*;
@RestController
public class PublicController {
    @GetMapping("/api/orders")
    public String orders() { return "o"; }
    @GetMapping("/pages/home")
    public String home() { return "h"; }
}
