"""
FR07-01: lexical/statistical feature engineering for the Evaluator's
payload classifier. LightGBM (a tabular gradient-boosting model) can't
take a raw payload string directly — these are the hand-engineered
numeric features standard in SQLi/XSS-detection literature (length,
special-character counts, keyword hits, entropy, etc.), used both to
build the training table (evaluator_train.py) and at runtime
(evaluator.py) so the exact same feature extraction is applied in both
places — a classic, easy-to-miss source of train/serve skew otherwise.
"""
import math
import re
from collections import Counter

_SQL_KEYWORDS = [
    "select", "union", "insert", "update", "delete", "drop", "exec", "execute",
    "waitfor", "sleep", "benchmark", "information_schema", "concat", "having",
    "declare", "cast", "convert", "xp_cmdshell", "load_file", "outfile",
]
_XSS_KEYWORDS = [
    "<script", "javascript:", "onerror", "onload", "onclick", "onmouseover",
    "alert(", "eval(", "document.cookie", "<img", "<svg", "<iframe", "fromcharcode",
]
_SQLI_COMMENT_RE = re.compile(r"(--|#|/\*)")
_WHITESPACE_RE = re.compile(r"\s")
_DIGIT_RE = re.compile(r"\d")
_ALNUM_RE = re.compile(r"[a-zA-Z0-9]")

FEATURE_NAMES = [
    "length", "num_special_chars", "special_char_ratio", "num_quotes",
    "num_angle_brackets", "num_parens", "num_semicolons", "num_equals",
    "num_comments", "num_whitespace", "digit_ratio", "alnum_ratio",
    "entropy", "sql_keyword_count", "xss_keyword_count", "max_consecutive_special",
    "num_percent", "upper_ratio",
]


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    length = len(s)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _max_consecutive_special(s: str) -> int:
    best = cur = 0
    for ch in s:
        if not ch.isalnum() and not ch.isspace():
            cur += 1
            best = max(best, cur)
        else:
            cur = 0
    return best


def extract_features(text: str) -> list:
    """Returns a flat list in FEATURE_NAMES order — callers build a
    DataFrame/array from many of these, column order must stay fixed."""
    text = text or ""
    length = len(text)
    lower = text.lower()
    special = sum(1 for c in text if not c.isalnum() and not c.isspace())

    return [
        length,
        special,
        special / length if length else 0.0,
        text.count("'") + text.count('"'),
        text.count("<") + text.count(">"),
        text.count("(") + text.count(")"),
        text.count(";"),
        text.count("="),
        len(_SQLI_COMMENT_RE.findall(text)),
        len(_WHITESPACE_RE.findall(text)),
        (len(_DIGIT_RE.findall(text)) / length) if length else 0.0,
        (len(_ALNUM_RE.findall(text)) / length) if length else 0.0,
        _shannon_entropy(text),
        sum(1 for kw in _SQL_KEYWORDS if kw in lower),
        sum(1 for kw in _XSS_KEYWORDS if kw in lower),
        _max_consecutive_special(text),
        text.count("%"),
        (sum(1 for c in text if c.isupper()) / length) if length else 0.0,
    ]
