package fx;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api")
public class SignupResource {
    private final MailService mailService;

    public SignupResource(MailService mailService) {
        this.mailService = mailService;
    }

    @PostMapping("/signup")
    public void signup(@RequestBody String mail) {
        mailService.sendWelcome(mail);
    }
}
