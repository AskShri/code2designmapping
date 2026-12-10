"""Webhook signature verification outside JavaScript (the JS detector has its own): SDK calls that check the
signature of an inbound request and fail on a bad one. Each is a `signing` control on the handler that
contains it and, because unsigned callers are rejected, an `authn` control too. A check whose failure is
caught and ignored, or whose error result is never tested, is only `signing`."""
import re
from ..model import evidence
from .provided import _mask_comments, TEST_PATH_RX

DET = "webhooks"

# language -> [(regex, name, style)]; style "throws" fails by exception, "err" returns a Go error
RULES = {
    "python": [(r"\b(?:stripe\.)?Webhook\.construct_event\(", "stripe:Webhook.construct_event", "throws"),
               (r"\bWebhookSignature\.verify_header\(", "stripe:WebhookSignature.verify_header", "throws")],
    "go": [(r"\bwebhook\.ConstructEvent(?:WithOptions|IgnoringTolerance|WithTolerance)?\(", "stripe:webhook.ConstructEvent", "err"),
           (r"\bwebhook\.ValidatePayload(?:WithTolerance|IgnoringTolerance)?\(", "stripe:webhook.ValidatePayload", "err"),
           (r"\bgithub\.ValidatePayload(?:FromBody)?\(", "github:ValidatePayload", "err")],
    "java": [(r"\bWebhook\.constructEvent\(", "stripe:Webhook.constructEvent", "throws"),
             (r"\bWebhook\.Signature\.verifyHeader\(", "stripe:Webhook.Signature.verifyHeader", "throws")],
    "c_sharp": [(r"\bEventUtility\.ConstructEvent(?:Async)?\(", "stripe:EventUtility.ConstructEvent", "throws"),
                (r"\bEventUtility\.ValidateSignature\(", "stripe:EventUtility.ValidateSignature", "throws")],
}
JS_RULES = [(r"\b(?:twilio\.)?validateRequest(?:WithBody)?\(", "twilio:validateRequest", "bool", r"twilio"),
            (r"\bverifySlackRequest\(", "slack:verifySlackRequest", "throws", r"@slack/"),
            (r"\bwebhooks\.validate\(", "shopify:webhooks.validate", "bool", r"@shopify/"),
            (r"\b\w+\.verify\(", "svix:Webhook.verify", "throws", r"['\"]svix['\"]"),
            (r"\b\w+\.verifyAndReceive\(", "github:webhooks.verifyAndReceive", "throws", r"@octokit/webhooks"),
            (r"\b\w+\.verify\(", "github:webhooks.verify", "bool", r"@octokit/webhooks(?!-methods)"),
            (r"\btimingSafeEqual\(", "hmac signature check", "bool", r"createHmac\(")]
for _l in ("javascript", "typescript", "tsx"):
    RULES[_l] = JS_RULES
RULES["python"] += [(r"\bRequestValidator\([^)]*\)\s*\.validate\(|\bvalidator\.validate\(", "twilio:RequestValidator.validate", "bool", r"\btwilio\b"),
                    (r"\.is_valid(?:_request)?\(", "slack:SignatureVerifier.is_valid", "bool", r"slack_sdk|slackeventsapi|SignatureVerifier"),
                    (r"\.verify\(", "svix:Webhook.verify", "throws", r"\bsvix\b"),
                    (r"\bhmac\.compare_digest\(", "hmac signature check", "bool", r"\bhmac\.new\(")]
RULES["go"] += [(r"\bhmac\.Equal\(", "hmac signature check", "bool", r"\bhmac\.New\(")]
RULES["java"] += [(r"\bMessageDigest\.isEqual\(", "hmac signature check", "bool", r"\bMac\.getInstance\(")]
RULES["c_sharp"] += [(r"\bCryptographicOperations\.FixedTimeEquals\(", "hmac signature check", "bool", r"\bHMACSHA\d+")]
# a hand-written HMAC comparison is a webhook check only when it compares a signature taken from the request
SIG_NEAR_RX = re.compile(r"signature|x-hub|hmac|x-[\w-]*-sig", re.I)
REJECTS_RX = re.compile(r"\b(return|raise|throw|abort|panic)\b|\b4\d\d\b|Status(BadRequest|Unauthorized|Forbidden)|BadRequest\(|Unauthorized\(|Forbid\(|http\.Error|\bFatal")
SECRET_RX = re.compile(r"secret|getenv|environ|process\.env|Configuration\[", re.I)


def _no_strings(text):
    """String literals blanked (same length), so words inside log messages do not count as code."""
    return re.sub(r"\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`[^`]*`", lambda m: m.group(0)[0] + " " * (len(m.group(0)) - 2) + m.group(0)[-1] if len(m.group(0)) > 1 else m.group(0), text)


def _block(text, open_at):
    """Text of the brace block that opens at `open_at` (the index of its `{`)."""
    depth, i = 0, open_at
    while i < len(text):
        depth += {"{": 1, "}": -1}.get(text[i], 0)
        if depth == 0:
            return text[open_at + 1:i]
        i += 1
    return text[open_at + 1:]


def _enforced(text, start, end, lang, style):
    """A failed verification must reject the request: every except/catch of the surrounding try, or the
    `if err != nil` that tests the call's own error, returns, raises or answers 4xx."""
    if style == "err":
        line_start = text.rfind("\n", 0, start) + 1
        stmt_end = text.find("\n", end)
        stmt = text[line_start:stmt_end if stmt_end != -1 else len(text)]
        if not re.search(r"\berr\s*:?=", stmt):
            return False                 # the error is discarded (`event, _ :=`) or not bound to err
        m = re.match(r"\s*if\b[^{\n]*\{", stmt) if re.search(r"\berr\s*!=\s*nil", stmt) else \
            re.match(r"(?:\s*\n)*\s*if\s+err\s*!=\s*nil\s*\{", text[stmt_end:])
        if not m:
            return False
        base = line_start if re.search(r"\berr\s*!=\s*nil", stmt) else stmt_end
        return bool(REJECTS_RX.search(_block(text, base + m.end() - 1)))
    if lang == "python":
        lines = text[:start].count("\n")
        all_lines = text.splitlines()
        call_ind = len(all_lines[lines]) - len(all_lines[lines].lstrip())
        t = next((k for k in range(lines, max(-1, lines - 40), -1) if re.match(r"^\s*try\s*:", all_lines[k])
                  and len(all_lines[k]) - len(all_lines[k].lstrip()) < call_ind), None)
        if t is None:
            return True                  # not caught here: the exception ends the request
        ind = len(all_lines[t]) - len(all_lines[t].lstrip())
        ok, i = True, t + 1
        while i < len(all_lines):
            cur = len(all_lines[i]) - len(all_lines[i].lstrip())
            if all_lines[i].strip() and cur < ind:
                break
            if cur == ind and re.match(r"^\s*except\b", all_lines[i]):
                blk, i = [all_lines[i].split(":", 1)[-1]], i + 1
                while i < len(all_lines) and (not all_lines[i].strip() or len(all_lines[i]) - len(all_lines[i].lstrip()) > ind):
                    blk.append(all_lines[i]); i += 1
                ok = ok and bool(REJECTS_RX.search("\n".join(blk)))
                continue
            if cur == ind and all_lines[i].strip() and not re.match(r"^\s*(else|finally)\b", all_lines[i]) and i > t + 1:
                break
            i += 1
        return ok
    # Java / C#: the innermost try that contains the call, then every catch that follows its block
    depth, i, t = 0, start - 1, None
    while i >= 0:
        ch = text[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                if re.search(r"\btry\s*(\([^)]*\))?\s*$", text[max(0, i - 200):i]):
                    t = i
                    break
            else:
                depth -= 1
        i -= 1
    if t is None:
        return True
    pos = t + len(_block(text, t)) + 2
    ok, seen = True, False
    while True:
        m = re.match(r"\s*catch\b\s*(\([^)]*\))?\s*(when\s*\([^)]*\))?\s*\{", text[pos:])
        if not m:
            break
        seen = True
        body = _block(text, pos + m.end() - 1)
        ok = ok and bool(REJECTS_RX.search(body))
        pos = pos + m.end() + len(body) + 1
    return ok if seen else True


def _block_after(text, if_start, lang):
    """Body of the `if` statement that starts at `if_start`: indented lines (Python) or the brace block."""
    if lang == "python":
        lines = text[if_start:].splitlines()
        whole = text.splitlines()[text[:if_start].count("\n")]
        ind = len(whole) - len(whole.lstrip())
        head = lines[0].split(":", 1)[-1] if ":" in lines[0] else ""
        blk = [head]
        for ln in lines[1:]:
            if ln.strip() and len(ln) - len(ln.lstrip()) <= ind:
                break
            blk.append(ln)
        return "\n".join(blk)
    o = text.find("{", if_start)
    nl = text.find("\n", if_start)
    if o == -1 or (nl != -1 and o > nl + 1 and "{" not in text[nl:nl + 20]):
        return text[if_start:nl if nl != -1 else len(text)]       # brace-less `if (!ok) return ...;`
    return _block(text, o)


def _bool_enforced(text, start, end, lang):
    """A verifier that returns true/false protects the route only when a false result rejects the request."""
    line_start = text.rfind("\n", 0, start) + 1
    stmt_end = text.find("\n", end)
    stmt_end = len(text) if stmt_end == -1 else stmt_end
    stmt = text[line_start:stmt_end]
    neg = r"(!\s*(?:await\s+)?[\w.$]*\(?|\bnot\s+(?:await\s+)?)"
    before = text[line_start:start]
    if re.search(r"\b(if|elif)\b", before):
        negated = bool(re.search(r"(!\s*(?:await\s+)?[\w.$(]*|\bnot\s+(?:await\s+)?[\w.(]*)$", before)) or bool(re.search(r"(==\s*false|!=\s*true|is\s+False|==\s*False)", stmt, re.I))
        body = _block_after(text, line_start + re.search(r"\b(if|elif)\b", before).start(), lang)
        if negated:
            return bool(REJECTS_RX.search(body))
        # `if valid { handle } else { reject }` or the code after the block rejects only inside it: accept when an else rejects
        after = text[line_start + len(stmt):][:len(body) + 400]
        em = re.search(r"\belse\b", after[len(body) - len(stmt) if len(body) > len(stmt) else 0:])
        return bool(em) and bool(REJECTS_RX.search(after[after.find("else"):][:300]))
    vm = re.match(r"\s*(?:const|let|var|final|bool|boolean|auto)?\s*([A-Za-z_]\w*)\s*(?::\s*\w+)?\s*:?=\s*(?:await\s+)?(?:new\s+)?[\w.$]*(?:\([^()]*\)\s*\.)?$", before)
    if not vm:
        return False
    v = re.escape(vm.group(1))
    tail = text[stmt_end:stmt_end + 500]
    im = re.search(r"\b(if|elif)\b[^\n]*(!\s*" + v + r"\b|\bnot\s+" + v + r"\b|\b" + v + r"\s*(==\s*(false|False)|is\s+False|!=\s*true))", tail)
    return bool(im) and bool(REJECTS_RX.search(_block_after(text, stmt_end + im.start(), lang)))


def _conditional(text, start, lang):
    """True when the call runs only inside an `if` on a configured secret (so unsigned requests pass otherwise)."""
    if lang == "python":
        lines = text[:start].splitlines() or [""]
        ind = len(text.splitlines()[len(lines) - 1]) - len(text.splitlines()[len(lines) - 1].lstrip())
        for ln in reversed(lines[:-1]):
            if not ln.strip():
                continue
            cur = len(ln) - len(ln.lstrip())
            if cur < ind:
                ind = cur
                if re.match(r"^\s*(async\s+)?def\b", ln):
                    return False
                if re.match(r"^\s*(if|elif)\b", ln) and SECRET_RX.search(ln):
                    return True
        return False
    depth, i = 0, start - 1
    while i >= 0:
        ch = text[i]
        if ch == "}":
            depth += 1
        elif ch == "{":
            if depth == 0:
                head = text[max(0, i - 200):i]
                head = head[max(head.rfind(";"), head.rfind("}"), head.rfind("{")) + 1:]
                if re.search(r"\b(func|def|class)\b|\)\s*(throws\s+[\w., ]+)?\s*$", head) and not re.search(r"\b(if|for|while|switch|catch|try|using|lock)\b", head):
                    return False
                if re.search(r"\bif\b", head) and SECRET_RX.search(head):
                    return True
            else:
                depth -= 1
        i -= 1
    return False


def run(idx, facts):
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        rules = RULES.get(sf.lang)
        if not rules or TEST_PATH_RX.search(sf.path) or getattr(sf, "is_test", False):
            continue
        text = _mask_comments(sf.text, sf.lang)
        code = _no_strings(text)
        seen = set()
        for rule in rules:
            rx, name, style = rule[:3]
            if len(rule) > 3 and not re.search(rule[3], sf.text):
                continue                   # the SDK (or the HMAC construction) this rule belongs to is not used in the file
            for m in re.finditer(rx, text):
                line = sf.line_of_offset(m.start())
                if line in seen:
                    continue
                if name == "hmac signature check" and not SIG_NEAR_RX.search("\n".join(sf.text.splitlines()[max(0, line - 16):line])):
                    continue
                seen.add(line)
                ev = evidence(sf, line, None, DET)
                facts.add("control", DET, ev, file=sf.path, control_kind="signing", name=name, scope="handler", handler_file=sf.path)
                ok = _bool_enforced(code, m.start(), m.end(), sf.lang, ) if style == "bool" else _enforced(code, m.start(), m.end(), "c_sharp" if sf.lang in ("javascript", "typescript", "tsx") else sf.lang, style)
                if ok:
                    # verified only when a secret is configured: the route accepts unsigned requests otherwise
                    facts.add("control", DET, ev, file=sf.path, control_kind="authn", name="signature:" + name, scope="handler", handler_file=sf.path,
                              **({"conditional": True} if _conditional(code, m.start(), sf.lang) else {}))
