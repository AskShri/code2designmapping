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
# (call regex, name, style, text the file must contain[, constructor]). With a constructor the call must be made on a
# value built by it (`wh = new Webhook(secret); wh.verify(..)`), so an unrelated `.verify(` or `.validate(` in a file that
# merely imports the SDK is not a signature check. Styles: "throws"; "bool" (false on a bad signature); "await_bool"
# (a promise of one); "valid_obj" (an object whose `.valid` says so).
_TW = r"validate(?:Request(?:WithBody)?|ExpressRequest|IncomingRequest)"
JS_RULES = [(r"\btwilio\." + _TW + r"\(", "twilio:validateRequest", "bool", r"['\"]twilio['\"]"),
            (r"(?<![\w.$])" + _TW + r"\(", "twilio:validateRequest", "bool", r"\{[^}]*\bvalidate\w*Request\w*[^}]*\}\s*(?:=\s*require\(\s*|from\s*)['\"]twilio"),
            (r"\bverifySlackRequest\(", "slack:verifySlackRequest", "throws", r"@slack/"),
            (r"\bisValidSlackRequest\(", "slack:isValidSlackRequest", "bool", r"@slack/"),
            (r"\bverifyRequestSignature\(", "slack:verifyRequestSignature", "throws", r"@slack/events-api"),
            (r"\bwebhooks\.validate\(", "shopify:webhooks.validate", "valid_obj", r"@shopify/|shopify"),
            (r"\bwebhooks\.process\(", "shopify:webhooks.process", "throws", r"@shopify/"),
            (r"\bauthenticate\.webhook\(", "shopify:authenticate.webhook", "throws", r"@shopify/|shopify\.server"),
            (r"\.verify\(", "svix:Webhook.verify", "throws", r"['\"]svix['\"]", "Webhook"),
            (r"\.verifyAndReceive\(", "github:webhooks.verifyAndReceive", "throws", r"@octokit/webhooks", "Webhooks"),
            (r"\.verify\(", "github:webhooks.verify", "await_bool", r"@octokit/webhooks", "Webhooks"),
            (r"\btimingSafeEqual\(", "hmac signature check", "bool", r"createHmac\(")]
for _l in ("javascript", "typescript", "tsx"):
    RULES[_l] = JS_RULES
RULES["python"] += [(r"\.validate\(", "twilio:RequestValidator.validate", "bool", r"\btwilio\b", "RequestValidator"),
                    (r"\.is_valid(?:_request)?\(", "slack:SignatureVerifier.is_valid", "bool", r"slack_sdk|slackeventsapi", "SignatureVerifier"),
                    (r"\.verify\(", "svix:Webhook.verify", "throws", r"\bsvix\b", "Webhook"),
                    (r"\bhmac\.compare_digest\(", "hmac signature check", "bool", r"\bhmac\.new\(")]
RULES["go"] += [(r"\bhmac\.Equal\(", "hmac signature check", "bool", r"\bhmac\.New\(")]
RULES["java"] += [(r"\bMessageDigest\.isEqual\(", "hmac signature check", "bool", r"\bMac\.getInstance\(")]
RULES["c_sharp"] += [(r"\bCryptographicOperations\.FixedTimeEquals\(", "hmac signature check", "bool", r"\bHMACSHA\d+")]
# a hand-written HMAC comparison is a webhook check only when it compares a signature taken from the request. The
# comparison call and the HMAC constructor themselves do not count as that evidence.
SIG_NEAR_RX = re.compile(r"signature|x-hub|x-[\w-]*-sig", re.I)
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


def _if_body(text, if_pos, lang):
    """(body, index just past it) of the `if`/`else` statement that starts at `if_pos`."""
    if lang == "python":
        depth, i = 0, if_pos
        while i < len(text):                     # the colon that ends the condition, which may span lines
            c = text[i]
            if c in "([{":
                depth += 1
            elif c in ")]}":
                depth -= 1
            elif c == ":" and depth == 0:
                break
            elif c == "\n" and depth <= 0:
                return "", i
            i += 1
        ls = text.rfind("\n", 0, if_pos) + 1
        ind = len(text[ls:if_pos]) - len(text[ls:if_pos].lstrip()) if not text[ls:if_pos].strip() else len(text[ls:]) - len(text[ls:].lstrip())
        nl = text.find("\n", i)
        nl = len(text) if nl == -1 else nl
        head = text[i + 1:nl]
        if head.strip():
            return head, min(nl + 1, len(text))                   # if x: return y
        j, blk = nl + 1, []
        while j < len(text):
            e = text.find("\n", j)
            e = len(text) if e == -1 else e
            ln = text[j:e]
            if ln.strip() and len(ln) - len(ln.lstrip()) <= ind:
                break
            blk.append(ln)
            j = e + 1
        return "\n".join(blk), min(j, len(text))
    depth, i = 0, if_pos
    while i < len(text):
        c = text[i]
        if c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
        elif c == "{" and depth == 0:
            body = _block(text, i)
            return body, i + len(body) + 2
        elif c in ";\n" and depth == 0:
            rest = re.match(r"\s*\{", text[i:]) if c == "\n" else None
            if rest:
                body = _block(text, i + rest.end() - 1)
                return body, i + rest.end() + len(body) + 1
            if c == "\n" and text[if_pos:i].rstrip().endswith(")"):     # the statement is on the next line
                e = text.find("\n", i + 1)
                e = len(text) if e == -1 else e
                return text[i:e], e
            return text[if_pos:i], i + 1
        i += 1
    return text[if_pos:], len(text)


def _if_rejects(text, if_pos, negated, lang):
    """`if not valid: reject`, or `if valid: ... else: reject` with the else of this very `if`."""
    body, end = _if_body(text, if_pos, lang)
    if negated:
        return bool(REJECTS_RX.search(body))
    if lang == "python":
        ls = text.rfind("\n", 0, if_pos) + 1
        ind = len(text[ls:]) - len(text[ls:].lstrip())
        m = re.match(r"([ \t]*)else\s*:", text[end:])
        if not m or len(m.group(1)) != ind:
            return False
        return bool(REJECTS_RX.search(_if_body(text, end + len(m.group(1)), lang)[0]))
    m = re.match(r"\s*else\b(?!\s*if\b)", text[end:])
    return bool(m) and bool(REJECTS_RX.search(_if_body(text, end + m.end(), lang)[0] if text[end + m.end():].lstrip()[:1] == "{" else text[end + m.end():].split("\n", 1)[0]))


_FALSE_RX = r"(==\s*false|!=\s*true|is\s+False|==\s*False|===\s*false|!==\s*true)"


def _bool_enforced(text, start, end, lang, style="bool"):
    """A verifier that returns true/false protects the route only when a false result rejects the request."""
    line_start = text.rfind("\n", 0, start) + 1
    stmt_end = text.find("\n", end)
    stmt_end = len(text) if stmt_end == -1 else stmt_end
    stmt = text[line_start:stmt_end]
    before = text[line_start:start]
    if style == "await_bool" and not re.search(r"\bawait\b", before):
        return False                     # an un-awaited promise is always truthy
    not_rx = r"(!\s*\(*\s*(?:await\s+)?[\w.$(]*|\bnot\s+(?:await\s+)?[\w.(]*)$"
    m_if = re.search(r"\b(if|elif)\b", before)
    if lang == "python" and m_if and before[:m_if.start()].strip():      # x if valid else reject
        rest = text[end:stmt_end]
        em = re.search(r"\belse\b(.*)", rest)
        if re.search(not_rx, before):
            return bool(REJECTS_RX.search(before[:m_if.start()]))
        return bool(em) and bool(REJECTS_RX.search(em.group(1)))
    if m_if:
        if style == "valid_obj":
            return False                 # the object itself is always truthy
        negated = bool(re.search(not_rx, before)) or bool(re.search(_FALSE_RX, stmt))
        return _if_rejects(text, line_start + m_if.start(), negated, lang)
    dm = re.match(r"\s*(?:const|let|var)\s*\{([^}]*)\}\s*=\s*(?:await\s+)?[\w.$]*$", before)
    vm = re.match(r"\s*(?:const|let|var|final|bool|boolean|auto)?\s*([A-Za-z_]\w*)\s*(?::\s*\w+)?\s*:?=(?!=)[^\n]*$", before)
    if style == "valid_obj":
        if dm:
            vd = re.search(r"\bvalid\b(?:\s*:\s*(\w+))?", dm.group(1))
            if not vd:
                return False
            v = re.escape(vd.group(1) or "valid")
        elif vm:
            v = re.escape(vm.group(1)) + r"\.valid"
        else:
            return False
    elif vm:
        v = re.escape(vm.group(1))
    else:
        return False
    tail = text[stmt_end:stmt_end + 600]
    im = re.search(r"\b(if|elif)\b[^\n]*?(?<![\w.$])(!\s*|\bnot\s+)?" + v + r"(?![\w(])([^\n]*)", tail)
    if not im:
        return False
    negated = bool(im.group(2)) or bool(re.match(r"\s*" + _FALSE_RX, im.group(3)))
    return _if_rejects(text, stmt_end + im.start(), negated, lang)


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
            if len(rule) > 4:              # only calls on a value the SDK's constructor built
                ctor = r"(?:new\s+)?(?:\w+\.)*" + rule[4] + r"\("
                names = sorted({re.escape(n) for n in re.findall(r"([\w.$]+)\s*(?::\s*[\w.]+)?\s*=\s*(?:await\s+)?" + ctor, text)})
                rx = r"(?:" + ctor + r"[^()\n]*(?:\([^()\n]*\)[^()\n]*)*\)" + (r"|(?<![\w.$])(?:" + "|".join(names) + ")" if names else "") + r")\s*" + rx
            for m in re.finditer(rx, text):
                line = sf.line_of_offset(m.end() - 1)
                if line in seen:
                    continue
                lines_ = sf.text.splitlines()
                if name == "hmac signature check":
                    near = "\n".join(lines_[max(0, line - 16):line - 1]) + "\n" + re.sub(r"\b(?:hmac\.\w+|createHmac|timingSafeEqual|MessageDigest\.isEqual|FixedTimeEquals)\b", "", lines_[line - 1] if line <= len(lines_) else "")
                    if not SIG_NEAR_RX.search(re.sub(r"\b(?:hmac\.\w+|createHmac|Mac\.getInstance|HMACSHA\d+)\b", "", near)):
                        continue
                seen.add(line)
                ev = evidence(sf, line, None, DET)
                facts.add("control", DET, ev, file=sf.path, control_kind="signing", name=name, scope="handler", handler_file=sf.path)
                jsl = "c_sharp" if sf.lang in ("javascript", "typescript", "tsx") else sf.lang
                if style == "throws" or style == "err":
                    ok = _enforced(code, m.start(), m.end(), jsl, style)
                else:
                    ok = _bool_enforced(code, m.start(), m.end(), sf.lang, style)
                    if ok and name == "hmac signature check" and jsl == "c_sharp" and sf.lang != "c_sharp":
                        ok = _enforced(code, m.start(), m.end(), jsl, "throws")    # timingSafeEqual throws on a length mismatch: a swallowing catch lets it through
                if ok:
                    # verified only when a secret is configured: the route accepts unsigned requests otherwise
                    facts.add("control", DET, ev, file=sf.path, control_kind="authn", name="signature:" + name, scope="handler", handler_file=sf.path,
                              **({"conditional": True} if _conditional(code, m.start(), sf.lang) else {}))
