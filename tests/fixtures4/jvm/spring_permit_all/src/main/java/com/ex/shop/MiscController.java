package com.ex.shop;

import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import org.springframework.security.access.annotation.Secured;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;
import java.util.Map;

@RestController
@RequestMapping("/api/misc")
public class MiscController {
    @GetMapping("/anon")
    @Secured("IS_AUTHENTICATED_ANONYMOUSLY")
    public Map<String, Object> anon() { return Map.of("ok", true); }

    @GetMapping("/true")
    @PreAuthorize("true")
    public Map<String, Object> alwaysTrue() { return Map.of("ok", true); }

    @GetMapping("/open")
    @PermitAll
    public Map<String, Object> open() { return Map.of("ok", true); }

    // negative controls: these must stay blocking authz
    @GetMapping("/roles")
    @RolesAllowed("ADMIN")
    public Map<String, Object> roles() { return Map.of("ok", true); }

    @GetMapping("/authed")
    @PreAuthorize("isAuthenticated()")
    public Map<String, Object> authed() { return Map.of("ok", true); }
}
