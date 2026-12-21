package com.ex.client;
import org.springframework.cloud.openfeign.FeignClient;
import org.springframework.web.bind.annotation.*;

@FeignClient(
    name = "payments",
    url = "${payments.url}")
public interface PaymentsClient {
    @PostMapping("/charge")
    String charge(@RequestBody String req);
}
