package fx;

import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/members")
public class MemberResource {
    private final MemberRepository memberRepository;

    public MemberResource(MemberRepository memberRepository) {
        this.memberRepository = memberRepository;
    }

    @GetMapping("/same-line/{name}")
    public Long sameLine(@PathVariable String name) {
        return memberRepository.findOneByName(name).map(Member::getId).orElseThrow();
    }

    @GetMapping("/wrapped/{name}")
    public Long wrapped(@PathVariable String name) {
        return memberRepository
            .findOneByName(name)
            .map(Member::getId)
            .orElseThrow();
    }
}
