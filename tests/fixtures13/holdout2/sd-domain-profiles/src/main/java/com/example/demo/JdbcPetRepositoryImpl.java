package com.example.demo;

import org.springframework.context.annotation.Profile;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Repository;

import java.util.Collection;
import java.util.List;

@Repository
@Profile("jdbc")
public class JdbcPetRepositoryImpl implements PetRepository {

    private final JdbcTemplate jdbcTemplate;

    public JdbcPetRepositoryImpl(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @Override
    public Collection<Pet> findAll() {
        jdbcTemplate.queryForList("SELECT id FROM legacy_pets");
        return List.of();
    }
}
