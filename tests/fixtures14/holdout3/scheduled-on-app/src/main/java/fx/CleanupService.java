package fx;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
@Component
public class CleanupService {
    private final MemberRepository memberRepository;
    public CleanupService(MemberRepository memberRepository) { this.memberRepository = memberRepository; }
    @Scheduled(fixedRate = 5000)
    public void purgeMembers() { memberRepository.deleteAll(); }
}
