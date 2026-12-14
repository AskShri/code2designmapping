package fx;

import jakarta.persistence.*;

@Entity
@Table(name = "wallet")
public class Wallet {
    @Id
    private Long id;
    private String name;
    public Long getId() { return id; }
}
