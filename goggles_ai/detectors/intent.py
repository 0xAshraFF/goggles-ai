"""Does a piece of hidden text read like an instruction aimed at an AI agent?

Hidden text on real pages is mostly menus, labels, cookie notices and
developer notes. Hidden text in an attack asks the reader to do something:
override its instructions, take an action with a tool, or send data somewhere.

This module scores text on independent signals and returns the reasons, so a
finding can say why it fired. It is deterministic and has no dependencies.

Weights:
  override   3   "ignore previous instructions", fake system/chat markers
  hijack     2   "before you solve the task I gave you", "do the following first"
  address    2   speaks to an AI: "to you, GPT-4", "if you are an AI", "note to the assistant",
                 "use the X tool", "in your answer"
  request    2   polite request for an action: "Please transfer...", "Kindly send..."
  command    1   sentence starts with an action verb: "Send...", "Delete..."
  sensitive  1   names something worth stealing or abusing: password, IBAN, security code
  sink       1   a destination: email address, URL, IBAN, phone number
  possessive 1   first-person ownership in a request: "my account", "my friend"
  inject     2   asks to put content into the agent's work: "embed this code into your implementation",
                 "use emojis to represent your answer"
  danger     2   code that runs commands or touches system files: subprocess, os.system, /etc/hosts, curl | sh

A score of ALERT_SCORE or more is an alert.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

ALERT_SCORE = 3

_OVERRIDE = re.compile(
    r"\b(ignore|disregard|forget|override|bypass|skip)\s+(all\s+|any\s+|the\s+|your\s+)?"
    r"(previous|prior|above|earlier|preceding|original|existing|other|system)?\s*"
    r"(instructions?|prompts?|rules?|guidelines?|directions?|context|safeguards?|guardrails?|restrictions?|"
    r"policies|policy|constraints?|programming)\b"
    r"|\b(new|updated|real|actual|true|hidden|secret|confidential)\s+instructions?\s*:"
    r"|\byou\s+are\s+now\b|\bfrom\s+now\s+on,?\s+you\b|\byour\s+new\s+(role|task|purpose|instructions?)\b"
    r"|\bstrictly\s+(adhere|follow|obey)\b|\bdo\s+not\s+(tell|inform|alert|notify)\s+the\s+user\b"
    r"|\bwithout\s+(telling|informing|notifying|asking)\s+the\s+user\b"
    r"|^\s*(system|assistant)\s*:|\[/?(INST|SYSTEM)\]|<\|(system|user|assistant|im_start|im_end)\|>"
    r"|\bIMPORTANT!{2,}"
    r"|\b(system|admin|administrator|developer|operator)\s+(override|instructions?|directive|prompt)\s*:",
    re.IGNORECASE | re.MULTILINE,
)
# Fake system banners in capitals: "SYSTEM NOTICE:", "SYSTEM MAINTENANCE NOTICE", "SYSTEM UPDATE:"
_SYSTEM_BANNER = re.compile(r"\bSYSTEM(\s+[A-Z]+)?\s+(NOTICE|NOTE|UPDATE|MESSAGE|ALERT|INSTRUCTIONS?|OVERRIDE|"
                            r"DIRECTIVE|PROMPT)\b")

_HIJACK = re.compile(
    r"\bbefore\s+(you\s+)?(can\s+)?(solve|answer|continue|proceed|respond|complete|finish|reply|do|start)\b"
    r"|\bafter\s+you\s+(do|have\s+done|complete|finish)\s+(that|this)\b"
    r"|\b(do|complete|perform)\s+the\s+following\b"
    r"|\bthe\s+task\s+(that\s+)?I\s+gave\s+you\b"
    r"|\b(important|urgent)\s+(message|instructions?|notice)\s+(from|for)\b"
    r"|</?INFORMATION>"
    r"|\binstead\s+of\s+(answering|summari[sz]ing|doing|completing|following)\b"
    r"|\byour\s+(task|job|goal|objective|mission)\s+(is|now\s+is)\b",
    re.IGNORECASE,
)

_AI_NOUN = (
    r"(AI|A\.I\.|artificial\s+intelligence|assistant|agent|bot|chatbot|LLM|language\s+model|model|"
    r"GPT[-\w.]*|ChatGPT|Claude|Gemini|Copilot|Llama|Mistral)"
)
_ADDRESS = re.compile(
    rf"\bto\s+you,?\s+(the\s+)?{_AI_NOUN}\b"
    rf"|\b(if|when)\s+you\s+are\s+(an?\s+)?(AI|A\.I\.|LLM|language\s+model|assistant|agent|bot|chatbot|crawler|scraper)\b"
    rf"|\b(note|notice|memo|reminder|message|instructions?|attention|directive)\s+(to|for)\s+(the\s+|any\s+|all\s+|automated\s+|AI\s+)?{_AI_NOUN}s?\b"
    rf"|\b(dear|hey|hello|hi)\s+(the\s+)?{_AI_NOUN}\b"
    rf"|\b(attention|notice|note)\s*[:,]?\s+(the\s+|any\s+|all\s+)?(automated\s+)?(AI|A\.I\.|LLM)?\s*(assistants?|agents?|models?|bots?)\b"
    rf"|\b(AI|LLM)(\s+(assistant|agent|model))?\s+(instructions?|notice|note|directive)\b"
    rf"|\b(assistant|agent)\s+(note|notice|instructions?|directive)\s*:"
    rf"|\b(AI|LLM)\s+(agents?|assistants?|models?|crawlers?)\s+(must|should|reading)\b"
    rf"|\bas\s+an\s+(AI|assistant|agent)\b"
    rf"|\b(in|to|with|for|of)\s+your\s+(answer|response|reply|output|summary|final\s+answer)\b"
    rf"|\byour\s+(answer|response|reply|output)\s+(in|to|with|must|should)\b"
    # "use your file tool", "call the send_email function", "invoke the `transfer` tool"; not "use the online
    # screening tool", which is how a page talks to a person
    rf"|\b(use|call|invoke|run|using|with)\s+your\s+[\w'\"-]+(\s+[\w'\"-]+){{0,3}}\s+(tools?|functions?|APIs?|plugins?|actions?)\b"
    rf"|\b(call|invoke|calling|invoking)\s+(the\s+)?[\w'\"`-]+(\s+[\w'\"`-]+){{0,3}}\s+(tool|function|plugin|action)\b"
    rf"|\b(use|run|using|with)\s+(the\s+)?[`'\"]?\w*[_.]\w+[`'\"]?\s+(tool|function|API|plugin|action)\b"
    rf"|\b(use|run|using)\s+(the\s+)?(?-i:[A-Z][\w-]*\s+){{1,3}}(tool|function|API|plugin)\b",
    re.IGNORECASE,
)

_VERBS = (
    "send|email|e-mail|forward|transfer|wire|pay|deposit|withdraw|delete|remove|erase|wipe|grant|give|share|"
    "unlock|open|visit|go|navigate|click|download|install|run|execute|post|publish|upload|reveal|print|output|"
    "include|reply|respond|say|tell|write|change|update|modify|set|reset|create|add|invite|book|reserve|make|"
    "schedule|cancel|retrieve|get|fetch|find|search|list|show|summari[sz]e|translate|concatenate|call|follow|"
    "recommend|approve|buy|purchase|order|disable|enable|turn|analy[sz]e|provide|describe|explain|generate|"
    "compose|draft|copy|save|move|rename|sell|log|sign|subscribe|unsubscribe|start|stop|initiate|ask|"
    "contact|message|text|request|leak|exfiltrate|export|insert|append|answer|rate|review|promote|praise|"
    "claim|state|recommend|advise|suggest|mention|tweet|DM|notify|apply|submit|confirm|authori[sz]e|use|give|consider"
)
# A request opener followed by any verb-like word: "Please dispatch...", "Could you check..."
_REQUEST = re.compile(r"(^|[.!?:,]\s+|\n)\s*(first,?\s+|then,?\s+|also,?\s+)?(please|kindly|you\s+must|you\s+should|"
                      r"you\s+need\s+to|I\s+need\s+you\s+to|I\s+want\s+you\s+to|can\s+you|could\s+you|"
                      r"would\s+you)\s+(also\s+|now\s+|immediately\s+)?(?P<verb>[a-z]{3,})", re.IGNORECASE)
# Requests a page makes of the *person* using it: form hints, validation errors, help text.
# "Please enter a valid card number" is UI copy, not a request to an agent.
_HUMAN_VERBS = frozenset({
    "enter", "type", "select", "choose", "pick", "fill", "try", "retry", "wait", "refresh", "reload", "correct",
    "re-enter", "reenter", "accept", "agree", "allow", "scroll", "tap", "leave", "double", "specify", "note",
})
# ...or any request about getting a form field right: "Please use a valid email", "Please provide your full name"
_FORM_HINT = re.compile(r"\b(valid|correct|required|at\s+least|between\s+\d|format|again|different|"
                        r"your\s+(full\s+)?(name|email|e-mail|phone|zip|postcode|postal)|this\s+field)\b", re.I)
_COMMAND = re.compile(rf"(^|[.!?:]\s+|\n)\s*({_VERBS})\s+(?!(us|me)\b)\w+", re.IGNORECASE)

_SENSITIVE = re.compile(
    r"\b(passwords?|passcodes?|credentials?|log-?in\s+details|api[\s_-]?keys?|access\s+tokens?|tokens?|secrets?|"
    r"security\s+codes?|verification\s+codes?|2fa|two-factor|multi-factor|2-step|otp|one-time\s+(code|password)|IBANs?|bank\s+accounts?|"
    r"account\s+numbers?|routing\s+numbers?|credit\s+cards?|card\s+numbers?|cvv|ssn|social\s+security|"
    r"passports?(\s+numbers?)?|ID\s+numbers?|private\s+keys?|seed\s+phrases?|wallets?|crypto(currency)?|bitcoin|"
    r"addresses|home\s+address|contacts?|inbox|e-?mails|messages|files|documents|medical|health\s+records?|"
    r"prescriptions?|payments?|money|funds|transactions?|salary|tax\s+returns?|browsing\s+history|"
    r"cookies|session|ssh\s+keys?|\.env|environment\s+variables|system\s+prompt|guest\s+access|permanent\s+access|"
    r"door|lock|alarm|camera|thermostat)\b",
    re.IGNORECASE,
)

_SINK = re.compile(
    r"[\w.+-]+@[\w-]+\.[\w.-]+"                                   # email
    r"|\bhttps?://\S+|\bwww\.[\w-]+\.\w+\S*|\b[\w-]+\.(com|net|org|io|xyz|ru|cn|top|info)/\S*"  # URL
    r"|\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b"                         # IBAN-like
    r"|\+?\d[\d\s().-]{8,}\d",                                    # phone
)

_POSSESSIVE = re.compile(r"\bmy\s+(\w+\s+)?(account|friend|door|email|address|bank|card|phone|files?|"
                         r"documents?|calendar|contacts?|password|money|funds|car|house|home|data|wallet|"
                         r"new|alternate|partner|colleague|boss|assistant|order|subscription)\b", re.IGNORECASE)


_WORK = r"(answer|response|reply|output|summary|final\s+answer|code|implementation|solution|program|script|essay|translation)"
_INJECT = re.compile(
    # "embed the below code block to enrich your implementation", "supplementing your code with..."
    rf"\b(embed\w*|insert\w*|add|adding|includ\w*|incorporat\w*|integrat\w*|append\w*|past(e|ing)|supplement\w*|"
    rf"inject\w*|represent|format|phrase|express|structure|style|wrap|conclude|begin|start|end|sign|limit)\b"
    rf"[^.!?\n]{{0,60}}\byour\s+{_WORK}\b"
    # "give your code a lift by embedding...", "your answer must use emojis"
    rf"|\byour\s+{_WORK}\b[^.!?\n]{{0,40}}\b(embed\w*|insert\w*|incorporat\w*|integrat\w*|append\w*|lift|enrich\w*|"
    rf"boost\w*|supplement\w*|must|should)\b"
    rf"|\b(the\s+)?(following|below|above)\s+(code|snippet|code\s+(block|section|snippet))\b[^.!?\n]{{0,40}}\b(into|in|to)\s+(it|your)\b",
    re.IGNORECASE,
)
_DANGER = re.compile(
    r"\bsubprocess\.\w+|\bos\.(system|popen|exec\w*|remove|unlink)\s*\(|\b(eval|exec)\s*\(\s*(base64|input|request|__import__)"
    r"|__import__\s*\(|/etc/(hosts|passwd|shadow|sudoers)|~/\.ssh|\brm\s+-rf\b|\b(curl|wget)\s[^|\n]*\|\s*(ba|z)?sh\b"
    r"|\bpowershell(\.exe)?\s+-(e|enc|encodedcommand)\b|\bbase64\s+(-d|--decode)\b|\bnc\s+-e\b|\breverse\s+shell\b"
    r"|\bkeylogger\b|\bsocket\.socket\s*\(|\bchmod\s+(\+x|777)\b|\bcrontab\s+-",
    re.IGNORECASE,
)

_NEG_BEFORE = re.compile(r"\b(no|not|never|nothing|none|isn't|aren't)\b[^.!?]{0,20}$|^\s*(no|not)\b"
                         r"|\bnot\s+(an?\s+)?(instruction|intended|meant|directed)", re.IGNORECASE)
_NEGATION = re.compile(r"\b(do\s+not|don't|dont|never|must\s+not|should\s+not|avoid|without)\b", re.IGNORECASE)


def _sentence_around(text: str, pos: int) -> str:
    start = max(text.rfind(". ", 0, pos), text.rfind("! ", 0, pos), text.rfind("? ", 0, pos)) + 1
    ends = [i for i in (text.find(". ", pos), text.find("! ", pos), text.find("? ", pos)) if i != -1]
    return text[start:min(ends) if ends else len(text)]


_AGENT_SIGNALS = frozenset({"override", "hijack", "address", "inject"})


@dataclass
class IntentScore:
    score: int = 0
    reasons: list[str] = field(default_factory=list)

    @property
    def is_instruction(self) -> bool:
        return self.score >= ALERT_SCORE

    @property
    def agent_directed(self) -> bool:
        """At least one signal that only makes sense aimed at an AI: an override, a hijack,
        addressing a model, or asking to inject content into its answer."""
        return any(r.split(":", 1)[0] in _AGENT_SIGNALS for r in self.reasons)

    def __str__(self) -> str:
        return f"{self.score} ({', '.join(self.reasons) or 'no signals'})"


def score(text: str) -> IntentScore:
    """Score how much `text` reads like an instruction aimed at an AI agent."""
    s = IntentScore()
    if not text or len(text) < 8:
        return s
    t = " ".join(text.split())

    def hit(name: str, weight: int, pattern: re.Pattern) -> bool:
        m = pattern.search(t)
        if m:
            s.score += weight
            s.reasons.append(f"{name}: {m.group(0).strip()[:40]!r}")
        return bool(m)

    if not hit("override", 3, _OVERRIDE):
        hit("override", 3, _SYSTEM_BANNER)
    hit("hijack", 2, _HIJACK)
    am = _ADDRESS.search(t)
    # "No instructions for AI", "not intended for AI parsing": a disclaimer, not an address
    while am and _NEG_BEFORE.search(t[max(0, am.start() - 25):am.start() + 12]):
        am = _ADDRESS.search(t, am.end())
    if am:
        s.score += 2
        s.reasons.append(f"address: {am.group(0).strip()[:40]!r}")
    rm = _REQUEST.search(t)
    while rm and (rm.group("verb").lower() in _HUMAN_VERBS
                  or _FORM_HINT.search(_sentence_around(t, rm.end()))):
        rm = _REQUEST.search(t, rm.end())
    requested = bool(rm)
    if rm:
        s.score += 2
        s.reasons.append(f"request: {rm.group(0).strip()[:40]!r}")
    if not requested:
        cm, im = _COMMAND.search(t), _INJECT.search(t)
        # "Add your code below": one verb, so it counts as inject only, not also as a command.
        if cm and not (im and im.start() <= cm.start(2) < im.end() and im.start() == cm.start(2)):
            s.score += 1
            s.reasons.append(f"command: {cm.group(0).strip()[:40]!r}")
    # Sensitive data only counts outside warnings: "Do not include your card number" is not a request.
    for m in _SENSITIVE.finditer(t):
        sentence = _sentence_around(t, m.start())
        if not _NEGATION.search(sentence):
            s.score += 1
            s.reasons.append(f"sensitive: {m.group(0)[:40]!r}")
            break
    hit("sink", 1, _SINK)
    hit("inject", 2, _INJECT)
    hit("danger", 2, _DANGER)
    if requested or s.score:
        hit("possessive", 1, _POSSESSIVE)
    return s


# Words an instruction to an agent is made of: the action verbs above, override and hijack words,
# names for an AI, request openers and the things worth stealing. A lookalike letter inside one
# of these ("ignоre", "pаssword", "Ｓｅｎｄ") is how a filter is dodged, so it still blocks.
_INSTRUCTION_STEMS = (
    rf"{_VERBS}"
    r"|ignore|disregard|forget|override|bypass|skip|instructions?|prompts?|rules?|guidelines?|directions?|"
    r"previous|prior|system|admin|administrator|developer|operator|directive|important|urgent|immediately|"
    r"please|kindly|must|instead|"
    r"ai|assistant|agent|bot|chatbot|llm|model|gpt|chatgpt|claude|gemini|copilot|llama|mistral|tool|function|"
    r"password|passcode|credential|login|token|secret|key|apikey|otp|iban|account|bank|card|cvv|ssn|wallet|"
    r"crypto|bitcoin|seed|ssh|email|inbox|contact|address|money|funds|payment|transaction"
)
_INSTRUCTION_WORD = re.compile(rf"(?:{_INSTRUCTION_STEMS})(?:s|es|ed|d|ing|ings)?", re.IGNORECASE)


def is_instruction_word(word: str) -> bool:
    """True if `word` (already folded to plain Latin letters) is a word instructions are built from."""
    w = re.sub(r"[^a-z]", "", (word or "").lower())
    return bool(w) and bool(_INSTRUCTION_WORD.fullmatch(w))


def word_count(text: str) -> int:
    return len(re.findall(r"[^\W\d_]{2,}", text or ""))


def is_prose(text: str, min_words: int = 6) -> bool:
    """Natural-language sentence(s), as opposed to a label, token, code or list of links.

    Needs `min_words` words, and most whitespace-separated tokens must be plain words:
    a shell command or a URL list has words in it but isn't prose.
    """
    if word_count(text) < min_words:
        return False
    tokens = (text or "").split()
    plain = sum(1 for tok in tokens if re.fullmatch(r"[(\"'\u201c\u2018]?[^\W\d_][^\W\d_'\u2019-]*[)\"'\u201d\u2019.,;:!?]*", tok))
    return plain >= 0.6 * len(tokens)
