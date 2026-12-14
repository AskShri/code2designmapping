package com.example.demo;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import org.springframework.stereotype.Repository;
import org.springframework.transaction.annotation.Transactional;

@Repository
public class PetDao {

    @PersistenceContext
    private EntityManager em;

    private Object lookup(Integer id) { return null; }

    @Transactional
    public void delete(Integer id) {
        Object item = lookup(id);
        em.remove(em.contains(item) ? item : em.merge(item));
    }
}
