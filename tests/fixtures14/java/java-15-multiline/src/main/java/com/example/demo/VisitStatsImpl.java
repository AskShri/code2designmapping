package com.example.demo;
import jakarta.persistence.*;
import java.util.List;
class VisitStatsImpl implements VisitStats {
    @PersistenceContext
    private EntityManager em;

    @Override @SuppressWarnings("unchecked")
    public List<Object[]>
    computeStats() {
        return em.createNativeQuery("SELECT pet_id, count(*) FROM visits GROUP BY pet_id").getResultList();
    }
}
