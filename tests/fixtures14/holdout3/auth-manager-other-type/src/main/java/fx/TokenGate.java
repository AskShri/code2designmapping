package fx;

import org.springframework.stereotype.Component;

@Component
public class TokenGate {
    public String authenticate(String name) {
        return name.trim();
    }
}
