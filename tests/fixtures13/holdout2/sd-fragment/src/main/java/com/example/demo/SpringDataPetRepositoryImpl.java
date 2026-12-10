package com.example.demo;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.context.annotation.Profile;

@Profile("spring-data-jpa")
public class SpringDataPetRepositoryImpl implements PetRepositoryOverride {

    @PersistenceContext
    private EntityManager em;

    @Override
    public void delete(Pet pet) {
        this.em.createNativeQuery("DELETE FROM pet_tags WHERE pet_id=" + pet.hashCode()).executeUpdate();
    }
}
