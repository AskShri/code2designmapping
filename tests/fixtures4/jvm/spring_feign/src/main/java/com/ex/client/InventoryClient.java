package com.ex.client;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

@FeignClient(name = "inventory", url = "https://inventory.example.com")
public interface InventoryClient {
    @GetMapping("/stock/{sku}")
    int stock(@PathVariable("sku") String sku);

    @PostMapping("/reserve")
    void reserve(@RequestBody String body);
}
