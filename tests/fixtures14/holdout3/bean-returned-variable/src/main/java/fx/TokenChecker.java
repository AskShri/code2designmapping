package fx;

import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.stereotype.Component;

@Component
public class TokenChecker {
    private final MemberRepository memberRepository;

    public TokenChecker(MemberRepository memberRepository) {
        this.memberRepository = memberRepository;
    }

    public Jwt check(Jwt jwt) {
        if (memberRepository.findOneByName(jwt.getSubject()).isEmpty()) {
            throw new BadJwtException("unknown member");
        }
        return jwt;
    }
}
