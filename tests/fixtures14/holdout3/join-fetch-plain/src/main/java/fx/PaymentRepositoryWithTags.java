package fx;

import java.util.Optional;

public interface PaymentRepositoryWithTags {
    Optional<Payment> fetchTags(Optional<Payment> payment);
}
