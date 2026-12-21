package com.example.demo;
import org.springframework.web.bind.annotation.*;
import java.util.List;
@RestController
public class StatsController {
    private final PetRepository pets;
    public StatsController(PetRepository pets) { this.pets = pets; }
    @GetMapping("/stats")
    public List<Object[]> stats() { return pets.computeStats(); }
}
