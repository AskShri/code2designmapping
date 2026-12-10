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
        Object first = lookup(id);
        Object second = lookup(id + 1);
        em.remove(first != null ? first : second);
        em.createNativeQuery("SELECT tag FROM pet_tags WHERE pet_id = :id").setParameter("id", id).getResultList();
    }
}
