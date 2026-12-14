package fx;

import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

@Service
public class CleanupService {
    private final MemberRepository memberRepository;

    public CleanupService(MemberRepository memberRepository) {
        this.memberRepository = memberRepository;
    }

    @Scheduled(cron = "0 0 1 * * ?")
    public void purgeMembers() {
        memberRepository.deleteAll();
    }
}
