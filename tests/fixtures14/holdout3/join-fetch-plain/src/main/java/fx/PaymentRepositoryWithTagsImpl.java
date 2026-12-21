package fx;

import jakarta.persistence.EntityManager;
import jakarta.persistence.PersistenceContext;
import java.util.Optional;

public class PaymentRepositoryWithTagsImpl implements PaymentRepositoryWithTags {
    @PersistenceContext
    private EntityManager entityManager;

    @Override
    public Optional<Payment> fetchTags(Optional<Payment> payment) {
        return payment.map(this::fetchOne);
    }

    Payment fetchOne(Payment result) {
        return entityManager
            .createQuery("select payment from Payment payment left join fetch payment.tags where payment.id = :id", Payment.class)
            .setParameter("id", result.getId())
            .getSingleResult();
    }
}
