package fx;

import jakarta.persistence.*;

@Entity
@Table(name = "member")
public class Member {
    @Id
    private Long id;
    private String name;
    public Long getId() { return id; }
}
