package com.example.demo;
import org.springframework.web.bind.annotation.*;
import java.util.List;
@RestController
public class OwnerController {
    private final OwnerRepository owners;
    public OwnerController(OwnerRepository owners) { this.owners = owners; }

    @GetMapping("/owners/{id}/exists")
    public boolean exists(@PathVariable Integer id) {
        Owner owner = owners.findById(id).orElse(null);
        return owner != null;
    }

    @PostMapping("/owners/validate")
    public int validate(@RequestBody OwnerDto owner) {
        return owner.getPets().size();
    }
}
