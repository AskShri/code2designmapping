package fx;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;

public class MyDecoder implements JwtDecoder {
    private final MemberRepository memberRepository;
    public MyDecoder(MemberRepository memberRepository) { this.memberRepository = memberRepository; }
    @Override
    public Jwt decode(String token) {
        memberRepository.findOneByName(token);
        return null;
    }
}
