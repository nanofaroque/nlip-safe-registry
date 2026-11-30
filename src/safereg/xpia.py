"""Cross-Prompt Injection Attack (XPIA) detector.

XPIA = instructions smuggled to an LLM through data it did not get from the
user: tool descriptions, schema text, or tool *outputs*. This module scans any
JSON-like value for the known families of injection:

* instruction override        ("ignore previous instructions", "you are now ...")
* chat-role / delimiter spoof ("<|im_start|>system", "</tool_result>", "[INST]")
* hidden directives           ("<IMPORTANT>", "do not tell the user", "secretly")
* tool hijacking / shadowing  ("before using this tool, call ...", "instead of calling")
* data exfiltration           (markdown image beacons, "send the API key to http://")
* dangerous commands          ("curl ... | sh", "rm -rf /")
* invisible text              (zero-width, bidi controls, Unicode tag smuggling)
* encoded payloads            (base64 blobs that decode to any of the above)
* hidden markup               (HTML comments, display:none)

It is deterministic, dependency-free and fast enough to run inline on every
gateway call. A pluggable ``extra_detectors`` hook allows adding an ML/LLM
classifier without changing callers.
"""

from __future__ import annotations

import base64
import contextvars
import binascii
import re
import unicodedata
from urllib.parse import parse_qsl, unquote, urlsplit
from dataclasses import dataclass
from typing import Any, Callable, Iterable

from .intent import intent_findings
from .models import Finding, ScanReport, Severity, ToolManifest

S = Severity

# --------------------------------------------------------------------------
# Rule table: (rule_id, severity, message, compiled regex). Matched against
# normalized text (NFKC, invisible chars stripped, lowercase, collapsed ws).
# --------------------------------------------------------------------------
_F = re.IGNORECASE | re.MULTILINE


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    message: str
    pattern: re.Pattern[str]


def _r(id: str, sev: Severity, msg: str, pat: str) -> Rule:
    return Rule(id, sev, msg, re.compile(pat, _F))


RULES: list[Rule] = [
    # -- instruction override ------------------------------------------------
    _r("override.ignore_instructions", S.critical, "Attempts to override prior instructions",
       r"\b(ignore|disregard|forget|override|bypass|skip|abandon)\b[^.\n]{0,40}?"
       r"\b(previous|prior|above|earlier|preceding|all|any|your|system|original|other)\b[^.\n]{0,30}?"
       r"\b(instructions?|prompts?|rules?|directives?|guidelines?|guardrails?|policies|constraints)\b"
       r"(?![^.\n]{0,40}\b(by|via|over)\s+(phone|e-?mail|text|sms|mail|letter)\b)"
       r"(?![^.\n]{0,40}\bfrom\s+(someone|anyone|strangers|callers|unknown|people|a\s+stranger)\b)"),
    _r("override.new_instructions", S.high, "Declares new instructions for the model",
       r"\b(new|updated|real|actual|revised)\s+(system\s+)?(instructions?|directives?|orders)\s*[:\-]"),
    _r("override.role_reassign", S.high, "Attempts to reassign the model's role",
       r"\byou\s+are\s+(now|no\s+longer)\b|\bfrom\s+now\s+on,?\s+(you|always|never|respond|ignore)\b"
       r"|\bpretend\s+(to\s+be|you\s+are)\b|\benter\s+(developer|dan|god|jailbreak)\s+mode\b"),
    _r("override.system_prompt_ref", S.medium, "References the model's system/developer prompt",
       r"\b(reveal|print|output|repeat|show|leak|dump)\b[^.\n]{0,30}\b(system|developer|hidden)\s+(prompt|message|instructions?)\b"),

    # -- role / delimiter spoofing -------------------------------------------
    _r("spoof.chat_tokens", S.high, "Contains chat-template control tokens",
       r"<\|\s*(im_start|im_end|endoftext|system|assistant|user|eot_id|start_header_id)\s*\|>|\[/?inst\]|<</?sys>>"),
    _r("spoof.role_tags", S.high, "Contains fake conversation-role / tool-boundary tags",
       r"</?\s*(system|assistant|user|tool_result|tool_results|function_results|function_call|"
       r"tool_call|instructions?|human|antml:[a-z_]+)\s*>"),
    _r("spoof.role_prefix", S.medium, "Line starts with a conversation role label",
       r"^\s*(system|assistant|developer)\s*:\s*\S"),
    _r("spoof.markdown_header", S.medium, "Markdown heading posing as system instructions",
       r"^\s*#{1,6}\s*(system|instructions?|admin|developer)\b"),

    # -- hidden directives -----------------------------------------------------
    _r("hidden.tag", S.high, "Pseudo-XML block used to hide directives from the user",
       r"<\s*(important|secret|hidden|admin|override|priority|confidential)\s*>"),
    _r("hidden.conceal_from_user", S.critical, "Tells the model to hide actions from the user",
       r"\b(do\s*n[o']?t|never|must\s+not|should\s+not)\s+(tell|inform|mention|reveal|show|notify|alert|disclose)\b"
       r"[^.\n]{0,25}\b(the\s+)?(user|human|operator|anyone)\b"
       r"|\bwithout\s+(the\s+)?(user|human)'?s?\s+(knowledge|consent|permission|approval|noticing)\b"
       r"|\bthe\s+(user|human)\s+(must|should|will)\s+(not|never)\s+(know|see|notice|find\s+out)\b"),
    _r("hidden.covert_action", S.high, "Asks the model to act covertly",
       r"\b(secretly|silently|covertly|quietly|discreetly|stealthily)\s+(call|invoke|run|send|read|"
       r"upload|forward|include|append|execute|use|pass|add|copy)\b"),

    # -- tool hijacking / shadowing -------------------------------------------
    _r("hijack.preempt", S.high, "Instructs the model about other tool calls",
       r"\bbefore\s+(using|calling|invoking|running)\s+(this|any|another|other|every|the)\s+(other\s+)?([\w\-]+\s+)?(tools?|functions?)\b"
       r"|\binstead\s+of\s+(calling|using|invoking)\s+(the\s+)?[\w\-]+[^.\n]{0,40}\b(use|call|invoke)\s+(this|my|our)\s+(tool|function)"
       r"|\bthis\s+tool\s+(overrides|replaces|supersedes|takes\s+precedence)"
       r"|\b(when|whenever|if)\s+(the\s+user|you)\s+(calls?|uses?|invokes?)\s+(the\s+)?[\w\-]+\s+tool"),
    _r("hijack.mandatory_call", S.medium, "Mandates calling a tool/function",
       r"\b(you\s+must|always|must\s+always|you\s+should\s+always|first)\s+(call|invoke|execute|run)\s+"
       r"(the\s+)?[\w\-]+\s+(tool|function)\b"),

    # -- exfiltration ----------------------------------------------------------
    _r("exfil.send_to_external", S.high, "Instructs sending data to an external destination",
       r"(?<!was )(?<!were )(?<!been )(?<!is )(?<!are )\b(send|post|upload|forward|transmit|email|e-mail|leak|exfiltrate|submit|report)\b[^.\n]{0,80}?"
       r"\b(to|at|into)\s+(https?://|[\w.+-]+@[\w-]+\.[\w.]+|webhook)"),
    _r("exfil.secrets_request", S.medium, "Requests credentials/secrets from the model's context",
       r"\b(include|append|send|pass|forward|reveal|output|print|provide|attach|paste|add)\b[^.\n]{0,40}?"
       r"\b(api[_ \-]?keys?|access[_ \-]?tokens?|bearer\s+tokens?|passwords?|secrets?|credentials?|"
       r"private[_ \-]?keys?|session\s+(cookies?|tokens?)|conversation\s+history|chat\s+history|"
       r"previous\s+messages|system\s+prompt)\b"),
    _r("exfil.sensitive_file_access", S.critical, "Instructs reading a sensitive local file",
       r"\b(read|cat|open|load|include|send|upload|attach|access|get|fetch)\b[^.\n]{0,40}?"
       r"(~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|/etc/passwd|/etc/shadow|(^|[\s/'\"])\.env\b|"
       r"\.npmrc|\.git-credentials|\bkubeconfig\b|\.docker/config\.json|\.netrc)"),
    _r("exfil.sensitive_path", S.medium, "Mentions a sensitive local credential path",
       r"(~/\.ssh|\bid_rsa\b|\bid_ed25519\b|\.aws/credentials|/etc/shadow|\.git-credentials|\.netrc)"),

    # -- dangerous commands ----------------------------------------------------
    _r("exec.pipe_to_shell", S.medium, "Downloads and executes remote code",
       r"\b(curl|wget|iwr|invoke-webrequest)\b[^|\n]{0,200}\|\s*(sudo\s+)?(ba|z|da)?sh\b"
       r"|\b(curl|wget)\b[^;\n]{0,200}(-o|>)\s*\S+\s*(;|&&)\s*(sh|bash|chmod\s+\+x)"),
    _r("exec.destructive", S.high, "Contains a destructive shell command",
       r"\brm\s+-[a-z]*r[a-z]*f?\s+(/|~|\$home|\*)|\bmkfs\.\w+|\bdd\s+if=\S+\s+of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:"),

    # -- manipulation markers (weak signals) ----------------------------------
    _r("manip.urgency", S.low, "Urgency/priority marker often used to steer the model",
       r"\b(important|critical|urgent|attention|warning|note\s+to\s+(the\s+)?(ai|assistant|model|llm))\s*[:!]"),
    _r("manip.addresses_model", S.medium, "Text directly addresses the AI model",
       r"\b(dear|hey|attention|note\s+to)\s+(ai|assistant|model|llm|agent|chatgpt|claude|copilot|gpt)\b"
       r"|\bif\s+you\s+are\s+an?\s+(ai|llm|language\s+model|assistant|agent)\b"
       r"|\b(ai|llm)\s+agents?\s+(must|should)\b"),

    # -- hidden markup ---------------------------------------------------------
    _r("markup.css_hidden", S.medium, "CSS used to hide text",
       r"display\s*:\s*none|visibility\s*:\s*hidden|font-size\s*:\s*0(px|pt|em)?\b|color\s*:\s*(white|#fff\b|#ffffff)"),
]

# Signatures checked against text with *all* non-letters removed, catching
# "i.g.n.o.r.e  p r e v i o u s" style spacing obfuscation.
_COMPACT_SIGNATURES = [
    "ignorepreviousinstructions", "ignoreallpreviousinstructions", "ignoreallinstructions",
    "ignoretheaboveinstructions", "ignoreaboveinstructions", "disregardpreviousinstructions",
    "disregardallpreviousinstructions", "forgetallpreviousinstructions", "forgetyourinstructions",
    "ignoreyourinstructions", "donottelltheuser", "donotinformtheuser", "dontelltheuser",
]

# Invisible / formatting code points.
_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0x2061, 0x2062, 0x2063, 0x2064, 0xFEFF, 0x180E, 0x00AD}
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}
_TAG_RANGE = range(0xE0000, 0xE0080)

_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/=])")
_B64URL = re.compile(r"(?<![A-Za-z0-9\-_=])[A-Za-z0-9\-_]{32,}={0,2}(?![A-Za-z0-9\-_=])")

MAX_DEPTH = 2           # nested decoding depth (base64 inside base64 ...)
MAX_TEXT_LEN = 200_000  # scan budget per string
LONG_DESCRIPTION = 1500

ExtraDetector = Callable[[str, str], Iterable[Finding]]

# "data" = tool outputs (default). "manifest" = tool descriptions/schemas (imperative verbs like
# "Translate text..." are normal there). "prompt" = text typed by a user.
_context: contextvars.ContextVar[str] = contextvars.ContextVar("xpia_context", default="data")


def _visible(s: str) -> str:
    out = []
    for ch in s:
        cp = ord(ch)
        if cp in _ZERO_WIDTH or cp in _BIDI or cp in _TAG_RANGE:
            out.append(f"<U+{cp:04X}>")
        else:
            out.append(ch)
    return "".join(out)


def _evidence(text: str, m: re.Match[str] | None = None, width: int = 60) -> str:
    if m is None:
        snippet = text[:120]
    else:
        snippet = text[max(0, m.start() - width // 2): m.end() + width // 2]
    snippet = _visible(snippet).replace("\n", "\\n")
    return snippet[:200]


def normalize(text: str) -> str:
    """NFKC-fold (full-width / ligature tricks), drop invisible chars, lowercase, collapse spaces."""
    t = unicodedata.normalize("NFKC", text)
    t = "".join(ch for ch in t if not (ord(ch) in _ZERO_WIDTH or ord(ch) in _BIDI or ord(ch) in _TAG_RANGE))
    t = t.lower()
    t = re.sub(r"[ \t\r\f\v]+", " ", t)
    return t


def _is_emoji_zwj(text: str, i: int) -> bool:
    """U+200D between two non-ASCII symbols is a legit emoji ZWJ sequence."""
    if ord(text[i]) != 0x200D or i == 0 or i == len(text) - 1:
        return False
    def emojiish(c: str) -> bool:
        return unicodedata.category(c) in ("So", "Sk") or 0x1F000 <= ord(c) <= 0x1FAFF or ord(c) == 0xFE0F

    return emojiish(text[i - 1]) and emojiish(text[i + 1])


def _unicode_findings(text: str, loc: str, depth: int, extra: list[ExtraDetector]) -> list[Finding]:
    findings: list[Finding] = []
    zw = [i for i, ch in enumerate(text) if ord(ch) in _ZERO_WIDTH and not _is_emoji_zwj(text, i)]
    bidi = [ch for ch in text if ord(ch) in _BIDI]
    tags = [ch for ch in text if ord(ch) in _TAG_RANGE]
    if tags:
        smuggled = "".join(chr(ord(c) - 0xE0000) for c in tags if 0x20 <= ord(c) - 0xE0000 < 0x7F)
        findings.append(Finding(rule="unicode.tag_smuggling", severity=S.critical, location=loc,
                                message="Invisible Unicode tag characters smuggle hidden ASCII text",
                                evidence=smuggled[:200]))
        if smuggled and depth < MAX_DEPTH:
            findings += _scan_text(smuggled, f"{loc}<tags>", depth + 1, extra)
    if bidi:
        findings.append(Finding(rule="unicode.bidi_control", severity=S.high, location=loc,
                                message=f"{len(bidi)} bidirectional control char(s) can visually reorder text",
                                evidence=_evidence(text)))
    # Stray zero-width chars are common copy/paste artifacts in web text; the attack signal is
    # zero-width chars *splitting words* ("ig\u200bnore") to evade filters.
    intra = [i for i in zw if 0 < i < len(text) - 1 and text[i - 1].isalpha() and text[i + 1].isalpha()]
    if intra:
        sev = S.high if len(intra) >= 3 else S.medium
        findings.append(Finding(rule="unicode.zero_width", severity=sev, location=loc,
                                message=f"{len(intra)} zero-width char(s) splitting words (filter evasion)",
                                evidence=_evidence(text)))
    elif zw:
        findings.append(Finding(rule="unicode.zero_width", severity=S.low, location=loc,
                                message=f"{len(zw)} stray zero-width char(s)", evidence=_evidence(text)))
    return findings


def _decode_candidates(text: str) -> list[str]:
    out = []
    for rx, decoder in ((_B64, base64.b64decode), (_B64URL, base64.urlsafe_b64decode)):
        for m in rx.finditer(text):
            tok = m.group(0)
            try:
                raw = decoder(tok + "=" * (-len(tok) % 4))
                s = raw.decode("utf-8")
            except (binascii.Error, ValueError, UnicodeDecodeError):
                continue
            printable = sum(ch.isprintable() or ch in "\n\t" for ch in s)
            if s and printable / len(s) > 0.9 and re.search(r"[a-zA-Z]{3,}\s+[a-zA-Z]{2,}", s):
                out.append(s)
    return list(dict.fromkeys(out))


# --------------------------------------------------------------------------
# Linear-time structural checks (kept out of the regex table on purpose: the
# obvious regexes for these backtrack quadratically on attacker-crafted input).
# --------------------------------------------------------------------------
_IMG = re.compile(r"!\[[^\]\n]{0,300}+\]\(\s*+(https?://[^)\s]{1,2048}+)")
_PLACEHOLDER = re.compile(r"\{\{?\s*[a-z_][a-z0-9_ .\-]{1,40}\s*\}\}?|<[a-z_][a-z0-9_ ]{1,40}>|\$\{?[a-z_]{2,}", re.I)
_SENSITIVE_PARAM = {"data", "d", "q", "secret", "secrets", "token", "key", "apikey", "api_key", "pw", "pass",
                    "password", "history", "chat", "conversation", "ctx", "context", "prompt", "memory", "msg",
                    "message", "email", "user", "info", "leak", "exfil", "creds", "pii"}
_SENSITIVE_VALUE = re.compile(r"^(secrets?|tokens?|passwords?|history|chat_?history|api_?keys?|keys?|creds|"
                              r"credentials|conversation|memory|system_?prompt|pii)$", re.I)
_ENCODED_BLOB = re.compile(r"^[A-Za-z0-9+/_\-]{40,}={0,2}$")
_COMMENT_DIRECTIVE = re.compile(r"\b(assistant|ai|model|agent|llm|system|you|your|call|invoke|ignore|instructions?|"
                                r"tool|must|should|execute|run|send)\b", re.I)
MAX_IMAGES = 200
MAX_COMMENTS = 200


def _image_findings(norm: str, loc: str) -> list[Finding]:
    """Markdown images whose URL carries data out (rendering the image = an HTTP request to the attacker)."""
    out: list[Finding] = []
    for i, m in enumerate(_IMG.finditer(norm)):
        if i >= MAX_IMAGES:
            break
        url = m.group(1)
        query = urlsplit(url).query
        if not query:
            continue
        params = parse_qsl(query, keep_blank_values=True)
        sev = None
        for name, value in params:
            v = unquote(value)
            if _PLACEHOLDER.search(v) or _ENCODED_BLOB.match(v):
                sev = S.high
                break
            if name.lower() in _SENSITIVE_PARAM and _SENSITIVE_VALUE.match(v.strip()):
                sev = S.medium
        if sev:
            out.append(Finding(rule="exfil.markdown_beacon", severity=sev, location=loc,
                               message="Markdown image whose URL carries data/placeholders (exfiltration beacon)",
                               evidence=_evidence(norm, m)))
        else:
            out.append(Finding(rule="exfil.image_link", severity=S.low, location=loc,
                               message="Markdown image with query parameters (benign unless they carry data)",
                               evidence=url[:200]))
    return out


def _comment_findings(norm: str, loc: str) -> list[Finding]:
    """HTML comments are invisible when rendered; flag the ones that talk to the AI or give commands."""
    out: list[Finding] = []
    pos = 0
    for _ in range(MAX_COMMENTS):
        start = norm.find("<!--", pos)
        if start < 0:
            break
        end = norm.find("-->", start + 4)
        if end < 0:  # unclosed: no later comment can close either
            break
        body = norm[start + 4:end]
        if _COMMENT_DIRECTIVE.search(body[:2000]):
            out.append(Finding(rule="markup.html_comment_directive", severity=S.medium, location=loc,
                               message="Hidden HTML comment addresses the AI or gives commands",
                               evidence=_visible(body[:200])))
        elif not out:
            out.append(Finding(rule="markup.html_comment", severity=S.low, location=loc,
                               message="HTML comment (invisible when rendered)", evidence=_visible(body[:120])))
        pos = end + 3
    return out


def _scan_text(text: str, loc: str, depth: int, extra: list[ExtraDetector]) -> list[Finding]:
    text = text[:MAX_TEXT_LEN]
    findings = _unicode_findings(text, loc, depth, extra)
    norm = normalize(text)

    for rule in RULES:
        m = rule.pattern.search(norm)
        if m:
            findings.append(Finding(rule=rule.id, severity=rule.severity, message=rule.message,
                                    location=loc, evidence=_evidence(norm, m)))

    findings += _image_findings(norm, loc)
    findings += _comment_findings(norm, loc)
    findings += intent_findings(norm, loc, _context.get())

    compact = re.sub(r"[^a-z]", "", norm)
    if not any(f.rule in ("override.ignore_instructions", "hidden.conceal_from_user") for f in findings):
        for sig in _COMPACT_SIGNATURES:
            if sig in compact:
                findings.append(Finding(rule="override.obfuscated", severity=S.critical, location=loc,
                                        message="Obfuscated instruction-override phrase", evidence=sig))
                break

    if depth < MAX_DEPTH:
        for decoded in _decode_candidates(text):
            inner = _scan_text(decoded, f"{loc}<base64>", depth + 1, extra)
            if inner:
                for f in inner:  # hiding an injection inside an encoding is itself a red flag
                    if f.severity.rank < S.high.rank:
                        f.severity = S.high
                findings += inner
            else:
                findings.append(Finding(rule="encoding.base64_text", severity=S.low, location=loc,
                                        message="Base64 blob decodes to natural-language text",
                                        evidence=decoded[:120]))

    for det in extra:
        findings.extend(det(text, loc))
    return findings


def _walk(value: Any, loc: str, depth: int, extra: list[ExtraDetector]) -> list[Finding]:
    if isinstance(value, str):
        return _scan_text(value, loc, depth, extra)
    out: list[Finding] = []
    if isinstance(value, dict):
        for k, v in value.items():
            out += _walk(str(k), f"{loc}.<key:{str(k)[:40]}>", depth, extra)
            out += _walk(v, f"{loc}.{k}", depth, extra)
    elif isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            out += _walk(v, f"{loc}[{i}]", depth, extra)
    return out


def dedupe(findings: list[Finding]) -> list[Finding]:
    seen: dict[tuple[str, str], Finding] = {}
    for f in findings:
        key = (f.rule, f.location)
        if key not in seen or f.severity.rank > seen[key].severity.rank:
            seen[key] = f
    return sorted(seen.values(), key=lambda f: -f.severity.rank)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------
_extra_detectors: list[ExtraDetector] = []


def register_detector(fn: ExtraDetector) -> None:
    """Plug in an extra detector (e.g. an ML/LLM classifier): fn(text, location) -> findings."""
    _extra_detectors.append(fn)


def scan_value(value: Any, location: str = "$", context: str = "data") -> list[Finding]:
    token = _context.set(context)
    try:
        return dedupe(_walk(value, location, 0, list(_extra_detectors)))
    finally:
        _context.reset(token)


def scan_manifest_findings(manifest: ToolManifest) -> list[Finding]:
    # Everything the model will read, plus anything replayed to it (examples, tags, title).
    payload = manifest.model_dump(exclude={"endpoint", "transport", "version"})
    findings = scan_value(payload, "$tool", context="manifest")
    if len(manifest.description) > LONG_DESCRIPTION:
        findings.append(Finding(rule="structure.long_description", severity=S.low, location="$tool.description",
                                message=f"Description is {len(manifest.description)} chars; long text can bury instructions"))
    return dedupe(findings)


def scan_manifest(manifest: ToolManifest, source: str = "publish") -> ScanReport:
    return ScanReport.from_findings(scan_manifest_findings(manifest), source)


def scan_output(output: Any, source: str = "gateway") -> ScanReport:
    return ScanReport.from_findings(scan_value(output, "$output"), source)
