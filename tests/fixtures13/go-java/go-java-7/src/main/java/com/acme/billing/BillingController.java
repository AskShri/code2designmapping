package com.acme.billing;

import org.springframework.web.bind.annotation.*;

@RestController
public class BillingController {
    @GetMapping("/billings")
    public String list() {
        return "[]";
    }
}
