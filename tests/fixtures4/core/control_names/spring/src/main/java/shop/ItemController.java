package shop;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.*;

@RestController
public class ItemController {
    @PreAuthorize("isAuthenticated()")
    @GetMapping("/items")
    public String list() { return "[]"; }

    @PreAuthorize("hasRole('ADMIN')")
    @DeleteMapping("/items/{id}")
    public void delete(@PathVariable String id) { }

    @PreAuthorize("permitAll()")
    @GetMapping("/catalog")
    public String catalog() { return "[]"; }
}
