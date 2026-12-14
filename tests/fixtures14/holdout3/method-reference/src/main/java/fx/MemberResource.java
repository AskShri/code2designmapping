package fx;

import java.util.Optional;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/members")
public class MemberResource {
    private final MemberRepository memberRepository;

    public MemberResource(MemberRepository memberRepository) {
        this.memberRepository = memberRepository;
    }

    @GetMapping("/call/{name}")
    public boolean call(@PathVariable String name) {
        return Optional.of(name).flatMap(n -> memberRepository.findOneByName(n)).isPresent();
    }

    @GetMapping("/reference/{name}")
    public boolean reference(@PathVariable String name) {
        return Optional.of(name).flatMap(memberRepository::findOneByName).isPresent();
    }

    @PostMapping("/reference")
    public boolean save(@RequestBody Member member) {
        return Optional.of(member).map(memberRepository::save).isPresent();
    }
}
