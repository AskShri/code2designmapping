package com.example.demo;

import org.springframework.web.bind.annotation.*;
import reactor.core.publisher.Mono;

@RestController
public class GreetingController {
	@GetMapping("/hello")
	public Mono<String> hello() {
		return Mono.just("hi");
	}
}
