package fx;

import org.springframework.stereotype.Service;

@Service
public class MailService {
    private final Outbox javaMailSender;

    public MailService(Outbox javaMailSender) {
        this.javaMailSender = javaMailSender;
    }

    public void sendWelcome(String to) {
        javaMailSender.send(to);
    }
}
