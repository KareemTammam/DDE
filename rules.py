"""Deterministic PII/secret detectors.

Each detector returns (matched_count, total_non_null, match_examples).
Values are never returned raw to the UI except through masking.
"""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Sequence, Tuple


# -----------------------------
# Utilities
# -----------------------------

def _is_null(v: Any) -> bool:
    if v is None:
        return True
    if isinstance(v, float) and math.isnan(v):
        return True
    s = str(v).strip()
    return s == "" or s.lower() in {"nan", "none", "null", "n/a", "na", "-"}


def _to_text(v: Any) -> str:
    if isinstance(v, float):
        # Avoid "12345.0" noise for integer-like floats
        if v.is_integer():
            return str(int(v))
    return str(v).strip()


def _digits_only(s: str) -> str:
    return re.sub(r"\D", "", s)


def luhn_check(number: str) -> bool:
    digits = _digits_only(number)
    if not (13 <= len(digits) <= 19):
        return False
    if digits == digits[0] * len(digits):
        return False
    total = 0
    parity = len(digits) % 2
    for i, ch in enumerate(digits):
        d = ord(ch) - 48
        if i % 2 == parity:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for ch in s:
        freq[ch] = freq.get(ch, 0) + 1
    n = len(s)
    ent = 0.0
    for c in freq.values():
        p = c / n
        ent -= p * math.log2(p)
    return ent


# -----------------------------
# Regex patterns
# -----------------------------

EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+\-])"
    r"[A-Za-z0-9._%+\-]{1,64}"
    r"@"
    r"[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,61}[A-Za-z0-9])?)+"
    r"(?![A-Za-z0-9._%+\-])"
)

# International phone: optional +, separators, 8-15 digits total.
PHONE_CANDIDATE_RE = re.compile(r"(?<!\w)(?:\+?\d[\d\s\-\.\(\)]{6,}\d)(?!\w)")

# Egyptian mobile (local): 010/011/012/015 + 8 digits (with optional +20/0)
EG_MOBILE_RE = re.compile(r"(?<!\d)(?:(?:\+?20)|0)?1[0125]\d{8}(?!\d)")

# Egyptian National ID: 14 digits, century 2/3, valid month/day-ish
EG_NID_RE = re.compile(r"(?<!\d)[23]\d{13}(?!\d)")

# Credit card candidate: 13-19 digits with optional spaces/dashes
CC_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")

# IBAN (generic)
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")

# US SSN
SSN_RE = re.compile(r"(?<!\d)(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}(?!\d)")

# IPv4
IPV4_RE = re.compile(
    r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}"
    r"(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"
)

# Common API keys / tokens
AWS_ACCESS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
GITHUB_TOKEN_RE = re.compile(r"\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{20,})\b")
SLACK_TOKEN_RE = re.compile(r"\b(?:xox[baprs]-[A-Za-z0-9\-]{10,})\b")
GOOGLE_API_RE = re.compile(r"\bAIza[0-9A-Za-z\-_]{35}\b")
STRIPE_RE = re.compile(r"\b(?:sk_live_[0-9a-zA-Z]{16,}|rk_live_[0-9a-zA-Z]{16,})\b")
JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")
PRIVATE_KEY_RE = re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----")
GENERIC_SECRET_ASSIGN_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd|pwd|access[_-]?key)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-\/\+=]{8,})['\"]?"
)
LONG_HEX_RE = re.compile(r"\b[a-fA-F0-9]{32,64}\b")
BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9_\-\.=]{16,}\b")

# Date-like patterns to avoid false phone matches
DATE_LIKE_RE = re.compile(
    r"^(?:19|20)\d{2}[-/.](?:0?[1-9]|1[0-2])[-/.](?:0?[1-9]|[12]\d|3[01])$"
    r"|^(?:0?[1-9]|[12]\d|3[01])[-/.](?:0?[1-9]|1[0-2])[-/.](?:19|20)?\d{2}$"
)


@dataclass
class RuleMatch:
    rule: str
    label: str
    severity: str  # high / medium / low
    matches: int
    total: int
    ratio: float
    examples_masked: List[str] = field(default_factory=list)

    @property
    def is_hit(self) -> bool:
        return self.matches > 0


def _collect_matches(values: Sequence[Any], predicate: Callable[[str], bool], max_examples: int = 3) -> Tuple[int, int, List[str]]:
    matched = 0
    total = 0
    examples: List[str] = []
    for v in values:
        if _is_null(v):
            continue
        total += 1
        s = _to_text(v)
        try:
            ok = predicate(s)
        except Exception:
            ok = False
        if ok:
            matched += 1
            if len(examples) < max_examples:
                examples.append(s)
    return matched, total, examples


def _ratio(matched: int, total: int) -> float:
    return (matched / total) if total else 0.0


# -----------------------------
# Individual detectors
# -----------------------------

def detect_email(values: Sequence[Any]) -> RuleMatch:
    m, t, ex = _collect_matches(values, lambda s: bool(EMAIL_RE.search(s)))
    return RuleMatch("email", "Email address", "high", m, t, _ratio(m, t), ex)


def _looks_like_phone(s: str) -> bool:
    s = s.strip()
    # Reject date-like strings
    if DATE_LIKE_RE.match(s):
        return False
    # Reject plain decimal amounts like 1234.56
    if re.fullmatch(r"\d+\.\d+", s):
        return False
    compact = re.sub(r"[\s\-\.\(\)]", "", s)
    if EG_MOBILE_RE.fullmatch(compact):
        return True
    # General phone candidate
    if not PHONE_CANDIDATE_RE.fullmatch(s) and not PHONE_CANDIDATE_RE.search(s):
        if not re.fullmatch(r"\+?[\d\s\-\.\(\)]{8,20}", s):
            return False
    digits = _digits_only(s)
    if len(digits) < 9 or len(digits) > 15:
        return False
    # 14 digits starting with 2/3 is likely Egyptian national ID
    if len(digits) == 14 and digits[0] in "23":
        return False
    if len(digits) <= 4:
        return False
    # If it's all digits and 16-19 long, likely a card
    if s.isdigit() and 16 <= len(digits) <= 19:
        return False
    # Heuristic: phones usually contain separators or leading + or known prefixes
    has_phone_shape = (
        s.startswith("+")
        or bool(re.search(r"[\s\-\.\(\)]", s))
        or (len(digits) in (10, 11, 12, 13) and digits.startswith(("01", "20", "1", "44", "971", "966", "33", "34", "39", "49", "7", "8")))
    )
    return has_phone_shape


def detect_phone(values: Sequence[Any]) -> RuleMatch:
    m, t, ex = _collect_matches(values, _looks_like_phone)
    return RuleMatch("phone", "Phone number", "high", m, t, _ratio(m, t), ex)


def _looks_like_eg_nid(s: str) -> bool:
    s = s.strip()
    if not EG_NID_RE.fullmatch(s):
        return False
    month = int(s[3:5])
    day = int(s[5:7])
    if not (1 <= month <= 12):
        return False
    if not (1 <= day <= 31):
        return False
    gov = int(s[7:9])
    if not (1 <= gov <= 88):
        return False
    return True


def detect_egyptian_national_id(values: Sequence[Any]) -> RuleMatch:
    m, t, ex = _collect_matches(values, _looks_like_eg_nid)
    return RuleMatch("egyptian_national_id", "Egyptian national ID", "high", m, t, _ratio(m, t), ex)


def _looks_like_credit_card(s: str) -> bool:
    digits = _digits_only(s)
    if not (13 <= len(digits) <= 19):
        return False
    # exclude 14-digit NID-shaped values
    if len(digits) == 14 and digits[0] in "23":
        return False
    # require the original to look like a card (mostly digits/spaces/dashes)
    if not re.fullmatch(r"[0-9 \-]{13,30}", s.strip()):
        # but allow plain digits
        if not s.strip().isdigit():
            return False
    return luhn_check(digits)


def detect_credit_card(values: Sequence[Any]) -> RuleMatch:
    m, t, ex = _collect_matches(values, _looks_like_credit_card)
    return RuleMatch("credit_card", "Credit card number", "high", m, t, _ratio(m, t), ex)


def detect_iban(values: Sequence[Any]) -> RuleMatch:
    def _is_iban(s: str) -> bool:
        compact = s.replace(" ", "").upper()
        if not IBAN_RE.fullmatch(compact):
            return False
        # basic mod-97 check
        rearranged = compact[4:] + compact[:4]
        numeric = ""
        for ch in rearranged:
            if ch.isdigit():
                numeric += ch
            else:
                numeric += str(ord(ch) - 55)
        try:
            return int(numeric) % 97 == 1
        except Exception:
            return False
    m, t, ex = _collect_matches(values, _is_iban)
    return RuleMatch("iban", "IBAN", "high", m, t, _ratio(m, t), ex)


def detect_ssn(values: Sequence[Any]) -> RuleMatch:
    m, t, ex = _collect_matches(values, lambda s: bool(SSN_RE.search(s)))
    return RuleMatch("ssn", "US SSN", "high", m, t, _ratio(m, t), ex)


def detect_ipv4(values: Sequence[Any]) -> RuleMatch:
    m, t, ex = _collect_matches(values, lambda s: bool(IPV4_RE.fullmatch(s.strip())))
    return RuleMatch("ipv4", "IPv4 address", "medium", m, t, _ratio(m, t), ex)


def _looks_like_secret(s: str) -> bool:
    if PRIVATE_KEY_RE.search(s):
        return True
    if AWS_ACCESS_KEY_RE.search(s):
        return True
    if GITHUB_TOKEN_RE.search(s):
        return True
    if SLACK_TOKEN_RE.search(s):
        return True
    if GOOGLE_API_RE.search(s):
        return True
    if STRIPE_RE.search(s):
        return True
    if JWT_RE.search(s):
        return True
    if BEARER_RE.search(s):
        return True
    m = GENERIC_SECRET_ASSIGN_RE.search(s)
    if m:
        candidate = m.group(1)
        if len(candidate) >= 10 and (any(c.isdigit() for c in candidate) or shannon_entropy(candidate) >= 3.0):
            return True
    stripped = s.strip()
    # Bare long high-entropy hex token
    if LONG_HEX_RE.fullmatch(stripped) and len(stripped) >= 32:
        if shannon_entropy(stripped) >= 3.2:
            return True
    # Generic long token-like string
    if re.fullmatch(r"[A-Za-z0-9_\-\/\+=]{28,}", stripped):
        if shannon_entropy(stripped) >= 4.0 and any(c.isdigit() for c in stripped) and any(c.isalpha() for c in stripped):
            return True
    return False


def detect_secret(values: Sequence[Any]) -> RuleMatch:
    m, t, ex = _collect_matches(values, _looks_like_secret)
    return RuleMatch("secret", "API key / token / secret", "high", m, t, _ratio(m, t), ex)


ALL_DETECTORS: List[Callable[[Sequence[Any]], RuleMatch]] = [
    detect_email,
    detect_phone,
    detect_egyptian_national_id,
    detect_credit_card,
    detect_iban,
    detect_ssn,
    detect_ipv4,
    detect_secret,
]


def scan_values(values: Sequence[Any]) -> List[RuleMatch]:
    """Run all detectors on a sequence of values."""
    results: List[RuleMatch] = []
    for detector in ALL_DETECTORS:
        res = detector(values)
        if res.matches > 0:
            results.append(res)
    sev_order = {"high": 0, "medium": 1, "low": 2}
    results.sort(key=lambda r: (sev_order.get(r.severity, 9), -r.ratio, -r.matches))
    return results


# -----------------------------
# Masking
# -----------------------------

def mask_email(s: str) -> str:
    def repl(m: re.Match) -> str:
        email = m.group(0)
        local, _, domain = email.partition("@")
        if len(local) <= 2:
            masked_local = (local[0] + "*") if local else "*"
        else:
            masked_local = local[0] + "*" * (len(local) - 2) + local[-1]
        return masked_local + "@" + domain
    return EMAIL_RE.sub(repl, s)


def mask_phone(s: str) -> str:
    digits = _digits_only(s)
    if len(digits) < 4:
        return "***"
    masked_digits = "*" * (len(digits) - 2) + digits[-2:]
    out = []
    di = 0
    for ch in s:
        if ch.isdigit():
            if di < len(masked_digits):
                out.append(masked_digits[di])
                di += 1
            else:
                out.append("*")
        else:
            out.append(ch)
    return "".join(out)


def mask_card(s: str) -> str:
    digits = _digits_only(s)
    if len(digits) <= 4:
        return "*" * len(digits)
    masked = "*" * (len(digits) - 4) + digits[-4:]
    out = []
    di = 0
    for ch in s:
        if ch.isdigit():
            out.append(masked[di])
            di += 1
        else:
            out.append(ch)
    return "".join(out)


def mask_nid(s: str) -> str:
    s = s.strip()
    if len(s) != 14:
        return "*" * len(s)
    return s[:3] + "*" * 8 + s[-3:]


def mask_iban(s: str) -> str:
    compact = s.replace(" ", "")
    if len(compact) <= 6:
        return "*" * len(compact)
    return compact[:4] + "*" * (len(compact) - 8) + compact[-4:]


def mask_ssn(s: str) -> str:
    return SSN_RE.sub("***-**-****", s)


def mask_ipv4(s: str) -> str:
    parts = s.strip().split(".")
    if len(parts) != 4:
        return "***.***.***.***"
    return f"{parts[0]}.{parts[1]}.*.*"


def mask_secret(s: str) -> str:
    stripped = s.strip()
    if len(stripped) <= 8:
        return "*" * len(stripped)
    keep_end = 4
    keep_start = 4
    middle_len = max(4, len(stripped) - keep_start - keep_end)
    return stripped[:keep_start] + "*" * min(12, middle_len) + stripped[-keep_end:]


def mask_value(value: Any, rule_names: Sequence[str]) -> str:
    """Mask a value based on the detected rule(s)."""
    if _is_null(value):
        return ""
    s = _to_text(value)
    rules = set(rule_names)
    if "secret" in rules:
        return mask_secret(s)
    if "credit_card" in rules and luhn_check(_digits_only(s)):
        return mask_card(s)
    if "egyptian_national_id" in rules and _looks_like_eg_nid(s.strip()):
        return mask_nid(s)
    if "iban" in rules:
        return mask_iban(s)
    if "ssn" in rules:
        s = mask_ssn(s)
    if "email" in rules:
        s = mask_email(s)
    if "phone" in rules:
        if _looks_like_phone(s) or EG_MOBILE_RE.search(re.sub(r"[\s\-\.\(\)]", "", s)):
            return mask_phone(s)
    if "ipv4" in rules:
        return mask_ipv4(s)
    # fallback
    if len(s) <= 4:
        return "*" * len(s)
    return s[:2] + "*" * (len(s) - 4) + s[-2:]


def mask_example(example: str, rule_name: str) -> str:
    return mask_value(example, [rule_name])
