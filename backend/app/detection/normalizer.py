"""Input normalization for the payload rules (P3.1).

Attackers hide a payload behind encodings that the target decodes but a regex does not. Each payload rule therefore
matches the raw text first and then these normalized views, so normalization can add a match but never remove one.

canonicalize()  undoes encodings: percent, %uXXXX, overlong UTF-8, HTML entities, \\xHH and \\uHHHH, NFKC, case, and
                invisible characters. It repeats until nothing changes, at most MAX_DECODE_ROUNDS times.
sql/shell/path  views additionally undo tricks that only mean something in that language.

Not handled, on purpose: anything that needs evaluation instead of decoding (string concatenation, CHAR(), base64,
shell variables and wildcards). eval/evasion.py measures those too.
"""
import re
import unicodedata
from html import unescape
from typing import Iterator, List, Optional
from urllib.parse import unquote

# Real clients encode once and nested proxies twice or three times. The limit bounds the work on hostile input.
MAX_DECODE_ROUNDS = 5

_OVERLONG_2 = re.compile(r"%c([01])%([89ab][0-9a-f])", re.I)
_OVERLONG_3 = re.compile(r"%e0%([89][0-9a-f])%([89ab][0-9a-f])", re.I)
_PERCENT_U = re.compile(r"%u([0-9a-f]{4})", re.I)
_BACKSLASH_ESCAPE = re.compile(r"\\(?:x([0-9a-f]{2})|u([0-9a-f]{4}))", re.I)
# The semicolon is required: without it "&section=2" in an ordinary query string would become a section sign.
_ENTITY = re.compile(r"&(?:#\d{1,7}|#x[0-9a-f]{1,6}|[a-z][a-z0-9]{1,31});", re.I)
_ODD_SPACE = re.compile(r"[\t\v\f\r\x85\xa0]")
_ELLIPSIS = "\u2026"
_PLAIN_WORD = re.compile(r"[\w.]*")


def _decode_once(text: str) -> str:
    text = _OVERLONG_3.sub(lambda m: chr((int(m[1], 16) & 0x3F) << 6 | int(m[2], 16) & 0x3F), text)
    text = _OVERLONG_2.sub(lambda m: chr(int(m[1]) << 6 | int(m[2], 16) & 0x3F), text)
    text = _PERCENT_U.sub(lambda m: chr(int(m[1], 16)), text)
    text = unquote(text, errors="replace")
    text = _ENTITY.sub(lambda m: unescape(m[0]), text)
    text = _BACKSLASH_ESCAPE.sub(lambda m: chr(int(m[1] or m[2], 16)), text)
    # NFKC turns an ellipsis into "...", so "more.../less" typed with one would look like path traversal.
    return _ELLIPSIS.join(unicodedata.normalize("NFKC", part) for part in text.split(_ELLIPSIS))


def _is_invisible(ch: str) -> bool:
    """Format characters (zero-width space, joiners, BOM) and control characters except newline."""
    return ch != "\n" and unicodedata.category(ch) in ("Cf", "Cc")


def canonicalize(text: str) -> str:
    """Decode until stable (bounded), then drop invisible characters and fold case. Newlines are kept."""
    text = text.replace("+", " ")  # form encoding; done first so that an encoded plus (%2B) stays a plus
    for _ in range(MAX_DECODE_ROUNDS):
        decoded = _decode_once(text)
        if decoded == text:
            break
        text = decoded
    text = _ODD_SPACE.sub(" ", text)
    return "".join(ch for ch in text if not _is_invisible(ch)).casefold()


def _squeeze(text: str) -> str:
    return re.sub(r"\s+", " ", text)


def sql_views(canonical: str) -> List[str]:
    """A comment can stand for a space (1/**/OR/**/1) or split a keyword (UN/**/ION), so return both readings."""
    text = re.sub(r"/\*!\d*(.*?)\*/", r" \1 ", canonical, flags=re.S)  # MySQL runs the body of /*! ... */
    return [_squeeze(re.sub(r"/\*.*?\*/", filler, text, flags=re.S)) for filler in (" ", "")]


def shell_views(canonical: str) -> List[str]:
    """Undo ${IFS} as a space, and quotes or backslashes placed inside a word (c''at, w\\hoami)."""
    text = re.sub(r"\$\{ifs\}|\$ifs(?:\$\d)?(?![a-z0-9_])", " ", canonical)
    text = re.sub(r"(?<=\w)(?:'+|\"+)(?=\w)", "", text)
    return [re.sub(r"(?<=[\w;|&`(\s])\\(?=[a-z])", "", text)]


def path_views(canonical: str) -> List[str]:
    """Use one separator, drop empty and "." segments and Tomcat-style path parameters (..;/)."""
    text = canonical.replace("\\", "/").replace("..;/", "../")
    return [re.sub(r"/(?:\.?/)+", "/", text)]


def inspection_views(texts: List[str], language_views=None) -> Iterator[str]:
    """Yield every raw text first, then the distinct normalized views of each."""
    seen = set()
    for text in texts:
        if text not in seen:
            seen.add(text)
            yield text
    for text in texts:
        canonical = canonicalize(text)
        for view in [canonical] + (language_views(canonical) if language_views else []):
            if view not in seen:
                seen.add(view)
                yield view


def event_texts(event) -> List[str]:
    """The attacker-controlled strings of an event: the resource, all text in the metadata at any depth, the names of
    parameters and the user name. Names that are one plain word cannot hold a payload and are left out, to save time."""
    texts, names, nested = [event.resource or ""], [event.username or ""], []
    if isinstance(event.metadata_json, dict):
        texts += [v for v in event.metadata_json.values() if isinstance(v, str)]
        names += event.metadata_json
        nested = [v for v in event.metadata_json.values() if isinstance(v, (dict, list))]
    while nested:
        item = nested.pop()
        if isinstance(item, dict):
            names += item
        for value in item.values() if isinstance(item, dict) else item:
            if isinstance(value, str):
                texts.append(value)
            elif isinstance(value, (dict, list)):
                nested.append(value)
    return texts + [n for n in names if not _PLAIN_WORD.fullmatch(n)]


def first_match(event, patterns, language_views=None) -> Optional[re.Match]:
    """First pattern match over the raw and normalized texts of an event, or None."""
    for view in inspection_views(event_texts(event), language_views):
        for pattern in patterns:
            match = pattern.search(view)
            if match:
                return match
    return None
