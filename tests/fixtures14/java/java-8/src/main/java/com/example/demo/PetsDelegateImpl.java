package com.example.demo;
import com.example.demo.api.PetsApiDelegate;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Service;
import java.util.List;

@Service
@PreAuthorize("hasRole('ADMIN')")
public class PetsDelegateImpl implements PetsApiDelegate {
    private final PetRepository repo;
    public PetsDelegateImpl(PetRepository repo) { this.repo = repo; }

    @Override
    public ResponseEntity<List<String>> listPets() {
        return ResponseEntity.ok(repo.findAll().stream().map(Pet::getName).toList());
    }

    @Override
    @PreAuthorize("hasRole('SUPER')")
    public ResponseEntity<Void> addPets() {
        repo.save(new Pet());
        return ResponseEntity.ok().build();
    }
}
