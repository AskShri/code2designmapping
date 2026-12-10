"""SARIF 2.1.0 export of weaknesses, so code scanning UIs (GitHub, Azure DevOps, IDEs) can show
them inline. One rule per weakness kind with its CWE (as a tag, a relationship to the CWE taxonomy
and a help link); results carry the evidence location and the DFD elements they apply to.

GitHub code scanning:
  * rules carry fullDescription, help (text and Markdown), precision and security-severity;
  * artifact URIs are relative to the repository root (the analysed directory's prefix inside its
    repository is prepended) and percent-encoded; SRCROOT is declared without a fixed `uri`;
  * GitHub matches alerts only by `partialFingerprints.primaryLocationLineHash`. It is computed (the
    same rolling hash as github/codeql-action) when the source tree is available: always in `analyze`,
    with `export --source-root` otherwise. The line-free weakness identity is kept as `c2dWeaknessId/v1`.

Review prompts (severity `info`, today only `unauthenticated_entry_point`) are not failures: they are
left out unless `include_review` is set, and then exported with kind `review`, level `none` and no
security-severity."""
import os, re, subprocess
from collections import OrderedDict
from urllib.parse import quote
from . import __version__
from .model import WEAKNESSES

LEVEL = {"high": "error", "medium": "warning", "low": "note", "info": "none"}
SECURITY_SEVERITY = {"high": "8.0", "medium": "5.0", "low": "3.0"}
# kind -> (full description, remediation (Markdown), precision)
WEAKNESS_DOCS = {
    "plaintext_credentials": ("A credential (password, API key, token or private key) is written in source code or a committed configuration file. Anyone who can read the repository or a build artifact can use it.",
                              "Move the value to a secret manager or an environment variable injected at deploy time, rotate the exposed credential, and remove it from history.", "high"),
    "tls_verification_disabled": ("An outbound connection disables TLS certificate verification, so a network attacker can impersonate the remote service and read or change the traffic.",
                                  "Remove the option that disables verification (`verify=False`, `rejectUnauthorized: false`, `InsecureSkipVerify`). For private certificate authorities, configure the CA bundle instead.", "high"),
    "unencrypted_transport": ("A request to a non-local host uses a cleartext protocol (http://, ws://, plain SMTP). Data and credentials on the link can be read or changed in transit.",
                              "Use the TLS variant of the protocol (https://, wss://, SMTP with STARTTLS) and reject downgrades.", "medium"),
    "permissive_cors": ("The cross-origin policy allows any origin, possibly with credentials, so any web page can call the API from a victim's browser.",
                        "Restrict allowed origins to a known list and never combine a wildcard origin with credentials.", "medium"),
    "csrf_disabled": ("Cross-site request forgery protection is turned off for state-changing requests that rely on cookies.",
                      "Re-enable the framework's CSRF protection, or use tokens in headers instead of cookies for authentication.", "medium"),
    "public_data_store": ("A data store is configured to be reachable from the internet (public bucket, open port or public access flag).",
                          "Remove public access, place the store in a private network and grant access per service identity.", "medium"),
    "unencrypted_data_store": ("A data store is declared without encryption at rest, so a copy of its disks or backups exposes the data.",
                               "Enable encryption at rest (managed keys at least) for the store and its backups.", "medium"),
    "debug_mode_enabled": ("The application server runs in debug mode, which can expose stack traces, configuration and an interactive console.",
                           "Disable debug mode outside development and drive it from configuration that defaults to off.", "high"),
    "unauthenticated_entry_point": ("An HTTP entry point has no detected authentication or authorization control. This is a prompt for review, not a finding: public pages and login routes are unauthenticated by design.",
                                    "Confirm the route is meant to be public. If not, add the authentication middleware or decorator the rest of the application uses.", "low"),
}
REVIEW_SEVERITIES = ("info",)


def _cwe_num(cwe):
    m = re.match(r"CWE-(\d+)$", str(cwe))
    return m.group(1) if m else None


def git_prefix(root):
    """Path of `root` inside its git repository ('' at the root or outside git)."""
    try:
        out = subprocess.run(["git", "-C", root, "rev-parse", "--show-prefix"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    return out.stdout.strip() if out.returncode == 0 else ""


# ---- github/codeql-action fingerprints.ts, ported: rolling hash over the first 100 non-space/tab
# characters from each line start, multiplier 37, unsigned 64-bit, '<hex>:<occurrence>'
_MASK = (1 << 64) - 1
_BLOCK = 100


def line_hashes(text):
    """1-based line number -> primaryLocationLineHash."""
    mod = 37
    first_mod = pow(mod, _BLOCK, 1 << 64)
    window, line_numbers = [0] * _BLOCK, [-1] * _BLOCK
    state = {"hash": 0, "index": 0, "line": 0, "start": True, "cr": False}
    counts, out = {}, {}

    def output():
        hv = format(state["hash"] & _MASK, "x")
        counts[hv] = counts.get(hv, 0) + 1
        out[line_numbers[state["index"]]] = f"{hv}:{counts[hv]}"
        line_numbers[state["index"]] = -1

    def update(cur):
        i = state["index"]
        begin = window[i]
        window[i] = cur
        state["hash"] = (mod * state["hash"] + cur - first_mod * begin) & _MASK
        state["index"] = (i + 1) % _BLOCK

    def process(cur):
        if cur in (32, 9) or (state["cr"] and cur == 10):
            state["cr"] = False
            return
        if cur == 13:
            cur, state["cr"] = 10, True
        else:
            state["cr"] = False
        if line_numbers[state["index"]] != -1:
            output()
        if state["start"]:
            state["start"] = False
            state["line"] += 1
            line_numbers[state["index"]] = state["line"]
        if cur == 10:
            state["start"] = True
        update(cur)
    data = text.encode("utf-16-le", "surrogatepass")
    for k in range(0, len(data), 2):
        process(data[k] | (data[k + 1] << 8))
    process(65535)
    for _ in range(_BLOCK):
        if line_numbers[state["index"]] != -1:
            output()
        update(0)
    return out


def to_sarif(ir, repo_url=None, source_root=None, include_review=False):
    prov = ir["provenance"]
    prefix = prov.get("path_prefix")
    if prefix is None:
        prefix = git_prefix(source_root) if source_root else ""
    weak = [w for w in ir["weaknesses"] if include_review or w.get("severity") not in REVIEW_SEVERITIES]
    kinds = sorted({w["kind"] for w in weak})
    meta = {}
    for w in weak:                                   # an IR may carry a kind this version does not know
        meta.setdefault(w["kind"], WEAKNESSES.get(w["kind"], (w.get("cwe", "CWE-0"), w.get("severity", "medium"), list(w.get("stride", [])), w.get("name", w["kind"]))))
    cwes = OrderedDict()
    for k in kinds:
        num = _cwe_num(meta[k][0])
        if num and num not in cwes:
            cwes[num] = meta[k][3]
    cwe_index = {n: i for i, n in enumerate(sorted(cwes, key=int))}
    rules = []
    for k in kinds:
        cwe, sev, stride, title = meta[k]
        review = sev in REVIEW_SEVERITIES
        full, remedy, precision = WEAKNESS_DOCS.get(k, (title, "Review the code at the reported location.", "medium"))
        num = _cwe_num(cwe)
        link = f"https://cwe.mitre.org/data/definitions/{num}.html" if num else "https://cwe.mitre.org/"
        tags = (["review"] if review else ["security", cwe] + ([f"external/cwe/cwe-{num}"] if num else [])) + ["STRIDE:" + "".join(map(str, stride))]
        props = OrderedDict(tags=tags, precision=precision)
        if review:
            props["cwe"] = cwe
        else:
            props["security-severity"] = SECURITY_SEVERITY.get(sev, "5.0")
        r = OrderedDict(id=f"c2d/{k}", name="".join(p.capitalize() for p in k.split("_")), shortDescription=OrderedDict(text=title),
                        fullDescription=OrderedDict(text=full[:1024]),
                        help=OrderedDict(text=f"{full}\n\nRemediation: {remedy}\n\n{cwe}: {link}",
                                         markdown=f"{full}\n\n**Remediation.** {remedy}\n\n[{cwe}]({link})"),
                        helpUri=link, defaultConfiguration=OrderedDict(level=LEVEL.get(sev, "warning")), properties=props)
        if num:
            r["relationships"] = [OrderedDict(target=OrderedDict(id=num, index=cwe_index[num], toolComponent=OrderedDict(name="CWE", index=0)), kinds=["superset"])]
        rules.append(r)
    names = {n["id"]: (n.get("name") or (f"{n['method']} {n['path']}" if "method" in n else n["id"])) for k in ("processes", "entities", "stores", "entry_points") for n in ir.get(k, [])}
    hashes = {}

    def line_hash(path, line):
        if not source_root:
            return None
        if path not in hashes:
            try:
                with open(os.path.join(source_root, path), encoding="utf-8", errors="replace", newline="") as fh:
                    hashes[path] = line_hashes(fh.read())
            except OSError:
                hashes[path] = {}
        return hashes[path].get(line)
    results = []
    for w in weak:
        review = meta[w["kind"]][1] in REVIEW_SEVERITIES
        res = OrderedDict(ruleId=f"c2d/{w['kind']}", ruleIndex=kinds.index(w["kind"]))
        if review:
            res["kind"] = "review"
        res["level"] = "none" if review else LEVEL.get(w.get("severity"), "warning")
        res["message"] = OrderedDict(text=f"{w.get('name', w['kind'])} ({w.get('cwe', '?')}). Applies to: {', '.join(names.get(x, x) for x in w.get('applies_to', [])[:5])}.")
        fp = OrderedDict()
        if w.get("evidence"):
            ev = w["evidence"][0]
            res["locations"] = [OrderedDict(physicalLocation=OrderedDict(artifactLocation=OrderedDict(uri=quote(prefix + ev["path"], safe="/"), uriBaseId="SRCROOT"),
                                                                       region=OrderedDict(startLine=ev["start_line"], endLine=ev["end_line"])))]
            h = line_hash(ev["path"], ev["start_line"])
            if h:
                fp["primaryLocationLineHash"] = h
        fp["c2dWeaknessId/v1"] = w["id"]
        res["partialFingerprints"] = fp
        res["properties"] = OrderedDict(dfdElements=list(w.get("applies_to", [])), stride=list(w.get("stride", [])))
        results.append(res)
    run = OrderedDict(tool=OrderedDict(driver=OrderedDict(name="code2design", version=__version__, semanticVersion=__version__, informationUri="https://github.com/AskShri/code2designmapping",
                                                          rules=rules, **({"supportedTaxonomies": [OrderedDict(name="CWE", index=0)]} if cwes else {}))),
                      originalUriBaseIds=OrderedDict(SRCROOT=OrderedDict(description=OrderedDict(text="Root of the repository checkout"))))
    if cwes:
        run["taxonomies"] = [OrderedDict(name="CWE", organization="MITRE", informationUri="https://cwe.mitre.org/",
                                         shortDescription=OrderedDict(text="Common Weakness Enumeration"),
                                         taxa=[OrderedDict(id=n, name=cwes[n], helpUri=f"https://cwe.mitre.org/data/definitions/{n}.html") for n in sorted(cwes, key=int)])]
    run["results"] = results
    if repo_url:
        vcp = OrderedDict(repositoryUri=repo_url)
        if prov.get("commit"):
            vcp["revisionId"] = prov["commit"]
        vcp["mappedTo"] = OrderedDict(uriBaseId="SRCROOT")
        run["versionControlProvenance"] = [vcp]
    return OrderedDict([("$schema", "https://json.schemastore.org/sarif-2.1.0.json"), ("version", "2.1.0"), ("runs", [run])])
