package io.shop.catalog;
import org.springframework.web.bind.annotation.*;
@RestController
public class CatalogApi {
    @GetMapping("/catalog")
    public String all() { return "[]"; }
}
