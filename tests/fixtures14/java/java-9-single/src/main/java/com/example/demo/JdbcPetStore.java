package com.example.demo;
import java.util.List;
import org.springframework.stereotype.Component;
import org.springframework.jdbc.core.JdbcTemplate;
@Component
public class JdbcPetStore implements Store<Pet> {
    private final JdbcTemplate jdbc;
    public JdbcPetStore(JdbcTemplate jdbc) { this.jdbc = jdbc; }
    public List<Pet> findAll() { return jdbc.query("SELECT id, name FROM pet_rows", (rs, i) -> new Pet()); }
    public Pet save(Pet p) { jdbc.update("INSERT INTO pet_rows(name) VALUES (?)", p.getName()); return p; }
}
