package com.acme.user;

import org.springframework.web.bind.annotation.*;

@RestController
public class UserController {
    @GetMapping("/users")
    public String list() {
        return "[]";
    }
}
