package fx;

import jakarta.persistence.*;
import java.util.HashSet;
import java.util.Set;

@Entity
@Table(name = "payment")
public class Payment {
    @Id
    private Long id;

    @ManyToOne(fetch = FetchType.LAZY)
    private Wallet wallet;

    @ManyToMany(fetch = FetchType.LAZY)
    @JoinTable(name = "payment_tag", joinColumns = @JoinColumn(name = "payment_id"), inverseJoinColumns = @JoinColumn(name = "tag_id"))
    private Set<Tag> tags = new HashSet<>();

    public Long getId() { return id; }
}
