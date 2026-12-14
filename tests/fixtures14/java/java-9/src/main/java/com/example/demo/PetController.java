package com.example.demo;
import org.springframework.web.bind.annotation.*;
import java.util.List;
@RestController
public class PetController {
    private final Store<Pet> pets;
    public PetController(Store<Pet> pets) { this.pets = pets; }
    @GetMapping("/pets")
    public List<Pet> list() { return pets.findAll(); }
}
