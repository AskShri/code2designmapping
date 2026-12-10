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
REJECTS_RX = re.compile(r"\b(return|raise|throw|abort|panic)\b|\b4\d\d\b|Status(BadRequest|Unauthorized|Forbidden)|BadRequest|Unauthorized|Forbid|http\.Error|Fatal", re.I)


SECRET_IF_RX = re.compile(r"\bif\b[^\n]*(secret|getenv|environ|process\.env|Configuration\[)[^\n]*$", re.I | re.M)


def _enforced(text, end, lang, style):
    """The lines after the call: a handler for the failure (except/catch, or `if err != nil`) must reject."""
    tail = text[end:end + 900]
    cut = re.search(r"\n(?:\s*(?:async\s+)?def\s|\s*@\w|class\s)" if lang == "python" else r"\n(?:func\s|\s*(?:public|private|protected|internal)\s[^;=\n]*\()", tail)
    if cut:
        tail = tail[:cut.start()]          # stay inside the function that makes the call
    if style == "err":
        m = re.search(r"\bif\s+[^{\n]*\berr\s*!=\s*nil\s*\{", tail)
        return bool(m) and bool(REJECTS_RX.search(tail[m.end():m.end() + 300]))
    m = re.search(r"\bexcept\b[^\n]*:|\bcatch\b\s*(\([^)]*\))?\s*\{", tail)
    if not m:
        return True                 # not caught here: the exception ends the request
    body = tail[m.end():m.end() + 300]
    if lang == "python":
        lines = tail.splitlines()
        ok, i, seen = True, 0, False
        while i < len(lines):
            em = re.match(r"^(\s*)except\b", lines[i])
            if em:
                seen, ind, blk, i = True, len(em.group(1)), [lines[i].split(":", 1)[-1]], i + 1
                while i < len(lines) and (not lines[i].strip() or len(lines[i]) - len(lines[i].lstrip()) > ind):
                    blk.append(lines[i]); i += 1
                ok = ok and bool(REJECTS_RX.search("\n".join(blk)))
                continue
            if seen:
                break
            i += 1
        return ok
    depth, i = 1, 0
    while i < len(body) and depth:
        depth += {"{": 1, "}": -1}.get(body[i], 0); i += 1
    return bool(REJECTS_RX.search(body[:i]))


def run(idx, facts):
    for sf in sorted(idx.files.values(), key=lambda f: f.path):
        rules = RULES.get(sf.lang)
        if not rules or TEST_PATH_RX.search(sf.path) or getattr(sf, "is_test", False):
            continue
        text = _mask_comments(sf.text, sf.lang)
        for rx, name, style in rules:
            for m in re.finditer(rx, text):
                ev = evidence(sf, sf.line_of_offset(m.start()), None, DET)
                facts.add("control", DET, ev, file=sf.path, control_kind="signing", name=name, scope="handler", handler_file=sf.path)
                if _enforced(text, m.end(), sf.lang, style):
                    # verified only when a secret is configured: the route accepts unsigned requests otherwise
                    cond = bool(SECRET_IF_RX.search("\n".join(text[:m.start()].splitlines()[-10:])))
                    facts.add("control", DET, ev, file=sf.path, control_kind="authn", name="signature:" + name, scope="handler", handler_file=sf.path,
                              **({"conditional": True} if cond else {}))
