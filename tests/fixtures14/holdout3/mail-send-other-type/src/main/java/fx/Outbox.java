package fx;

import java.util.ArrayList;
import java.util.List;
import org.springframework.stereotype.Component;

@Component
public class Outbox {
    private final List<String> items = new ArrayList<>();

    public void send(String to) {
        items.add(to);
    }
}
