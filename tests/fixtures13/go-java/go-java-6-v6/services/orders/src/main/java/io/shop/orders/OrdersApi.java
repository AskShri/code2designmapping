package io.shop.orders;
import org.springframework.web.bind.annotation.*;
@RestController
public class OrdersApi {
    @GetMapping("/orders")
    public String all() { return "[]"; }
}
