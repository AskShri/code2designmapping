package fx;

import java.util.Optional;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

public interface PaymentRepository extends PaymentRepositoryWithTags, JpaRepository<Payment, Long> {
    default Optional<Payment> findOneWithEagerRelationships(Long id) {
        return this.fetchTags(this.findOneWithWallet(id));
    }

    @Query("select payment from Payment payment left join fetch payment.wallet where payment.id = :id")
    Optional<Payment> findOneWithWallet(@Param("id") Long id);
}
