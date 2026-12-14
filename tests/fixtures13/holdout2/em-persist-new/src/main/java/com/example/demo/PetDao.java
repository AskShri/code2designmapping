package com.example.demo;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class PetDao {
    @PersistenceContext
    private EntityManager em;

    @Transactional
    public void delete(Integer id) {
        em.persist(new Pet(id, "x"));
    }
}
