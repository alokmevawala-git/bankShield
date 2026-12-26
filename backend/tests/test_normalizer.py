import time
from urllib.parse import quote

import pytest

from app.detection import normalizer
from app.detection.normalizer import canonicalize, inspection_views, path_views, shell_views, sql_views


@pytest.mark.parametrize("raw, expected", [
    ("%27%20OR%201%3D1", "' or 1=1"),
    ("%2527%2520OR", "' or"),
    ("%252525252e", "."),                       # five layers
    ("%%32%65", "."),                           # nested percent encoding
    ("%u0027", "'"),
    ("..%c0%af..%c1%9c", "../..\\"),            # overlong UTF-8
    ("%e0%80%af", "/"),
    ("&#x27; &#39; &lt;", "' ' <"),
    ("%26%2339%3B", "'"),                       # HTML entity inside percent encoding
    ("\\x2e\\u002e", ".."),
    ("\uff35\uff2e\uff29\uff2f\uff2e", "union"),
    ("\uff0527", "'"),                          # fullwidth percent sign, needs a second round
    ("Nik\u200bto", "nikto"),
    ("/etc/passwd%00.jpg", "/etc/passwd.jpg"),
    ("a+b%2Bc", "a b+c"),
    ("UNION%0ASELECT", "union\nselect"),        # a newline separates shell commands, so it is kept
])
def test_canonicalize(raw, expected):
    assert canonicalize(raw) == expected


@pytest.mark.parametrize("text", ["o'brien", "50% off", "100%", "a=1&section=2&copy=3", "%zz", "", "\u20b9500 & more", "c:\\users\\x"])
def test_ordinary_text_is_unchanged(text):
    assert canonicalize(text) == text


def test_ellipsis_does_not_become_traversal():
    assert "../" not in canonicalize("more\u2026/less")


def test_decode_loop_is_limited():
    def layers(n):
        text = "'"
        for _ in range(n):
            text = quote(text, safe="") if text != "'" else "%27"
        return text
    assert canonicalize(layers(normalizer.MAX_DECODE_ROUNDS)) == "'"
    assert canonicalize(layers(normalizer.MAX_DECODE_ROUNDS + 1)) == "%27"


@pytest.mark.parametrize("hostile", ["%25" * 100_000, "&amp;" * 60_000, "/*" * 100_000, "\\" * 200_000, "/." * 100_000, "\ufdfa" * 10_000])
def test_hostile_input_stays_cheap(hostile):
    start = time.perf_counter()
    c = canonicalize(hostile)
    sql_views(c), shell_views(c), path_views(c)
    assert time.perf_counter() - start < 5  # generous: this only guards against runaway (quadratic) work


def test_sql_views_read_comments_both_ways():
    assert "union select" in sql_views("un/**/ion sel/*x*/ect")[1]
    assert "1' or '1'='1" in sql_views("1'/**/or/**/'1'='1")[0]
    assert "union select" in sql_views("/*!50000union*/ /*!select*/ 1")[0]


def test_shell_views():
    assert shell_views("; ${ifs}cat${ifs}/etc/hosts") == [";  cat /etc/hosts"]
    assert shell_views(";cat$ifs$9/etc/hosts") == [";cat /etc/hosts"]
    assert shell_views(";c''at; w\\hoami; \\id") == [";cat; whoami; id"]


def test_path_views():
    assert path_views("/etc//passwd /etc/./passwd /etc/././/passwd") == ["/etc/passwd /etc/passwd /etc/passwd"]
    assert path_views("..;/..\\x") == ["../../x"]


def test_views_start_with_the_raw_text_and_do_not_repeat():
    assert list(inspection_views(["plain"], sql_views)) == ["plain"]
    assert list(inspection_views(["A%20b", "x"]))[:2] == ["A%20b", "x"]
