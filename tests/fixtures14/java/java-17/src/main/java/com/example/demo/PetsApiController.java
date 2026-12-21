package com.example.demo;
import org.springframework.web.bind.annotation.*;
@RestController
@RequestMapping("${openapi.petstore.base-path:/v2}")
public class PetsApiController {
    @GetMapping("/pets")
    public String pets() { return "p"; }
}
