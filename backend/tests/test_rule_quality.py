"""Rule behaviour that needs no database: disguised payloads, ordinary text, hostile input and ATT&CK tags (P3.3, P3.4)."""
import re
import time
from pathlib import Path

import pytest

import app.detection.rules as rules_package
from app.detection.attack_tags import ATTACK_TAGS
from app.detection.rules.rule_command_injection import evaluate_command_injection
from app.detection.rules.rule_network_recon import evaluate_network_recon
from app.detection.rules.rule_path_traversal import evaluate_path_traversal
from app.detection.rules.sql_injection import evaluate_sql_injection
from app.models.detection import Detection
from app.models.telemetry import SecurityEvent

PAYLOAD_RULES = [evaluate_sql_injection, evaluate_command_injection, evaluate_path_traversal]


def event(text, key="param"):
    return SecurityEvent(source="web", event_type="web_request", source_ip="198.51.100.10", resource="/api/v1/search",
                         metadata_json={key: text})


@pytest.mark.parametrize("rule, text", [
    (evaluate_sql_injection, "%2527%2520OR%25201%253D1%2523"),
    (evaluate_sql_injection, "1 UN/**/ION SEL/**/ECT 1,2"),
    (evaluate_sql_injection, "1 union%0Aselect 1,2"),
    (evaluate_sql_injection, "&#x27; or 1=1"),
    (evaluate_sql_injection, "admin'--"),
    (evaluate_sql_injection, "' OR 1=1-- -"),
    (evaluate_sql_injection, "OR x=x#"),
    (evaluate_sql_injection, "1; delete from accounts"),
    (evaluate_sql_injection, "select name, pin from cards"),
    (evaluate_command_injection, "%3B%20cat%20/tmp/x"),
    (evaluate_command_injection, ";w\\hoami"),
    (evaluate_command_injection, "; c''at /tmp/x"),
    (evaluate_command_injection, ";${IFS}id"),
    (evaluate_command_injection, "x & id"),
    (evaluate_path_traversal, "%252e%252e%252fapp"),
    (evaluate_path_traversal, "%c0%ae%c0%ae%c0%afapp"),
    (evaluate_path_traversal, "/etc/.//passwd"),
    (evaluate_path_traversal, "..;/app"),
])
def test_disguised_payload_is_detected(rule, text):
    assert rule(event(text)) is not None


@pytest.mark.parametrize("text", [
    "; echo $HOME", "|| ping -c 5 192.0.2.1", "&& dir C:\\", "| /usr/bin/id", "`tail -n 5 app.log`", "$(hostname)", "x;ps",
    "a\nwhoami", "& type C:\\app.ini", "; find / -perm -4000", "; sleep 10", "; 'grep' -r key .", "1|(ls)", "/usr/local/bin/python x",
    "system('id')", "shell_exec($x)", "$((7*6))", '<!--#exec cmd="x"-->', "() { :;}; x", "& for %i in (a b) do x",
    "; net user guest", "; taskkill /im app.exe", "| python3 -c 'x'", "; perl run.pl",
])
def test_command_injection_shapes(text):
    assert evaluate_command_injection(event(text)) is not None


@pytest.mark.parametrize("text", [
    "passport & id card", "name; id: 42", "Search & find my branch", "price | sort by date", "Alexa & Echo Dot", "call; ping me later",
    "cash & more", "head office & tail end", "skills: java | python | perl", "terms; time and date", "PS: thanks & PS call me",
    "operating system (Windows)", "ordering system (new)", "bill & env charges", "a=1&dir=asc&ps=20&sort=date&host=web",
    "transfer $(500)", "cost $5 + $6", "Mr & Mrs Cat", "net users & net income", "for 5% in (savings)", "rent; sleep well",
    "line one\ntype of account: savings\nid: 7", "food & date night", "/cabin/date", "wait () { }", "fees & last month's bill",
    "who | what | when", "print; copy to me", "time; more than 5", "R&D; host a meeting",
])
def test_ordinary_text_is_not_command_injection(text):
    assert evaluate_command_injection(event(text)) is None


@pytest.mark.parametrize("text", [
    "/etc/crontab", "/var/log/nginx/access.log", "/root/.bash_history", "/usr/local/etc/php.ini", "C:\\inetpub\\wwwroot\\x.asp",
    "d:/xampp/apache/conf/httpd.conf", "nginx.conf", "/app/web.config", ".ssh/id_rsa", "/site/error_log", "/logs/app.err",
    "..2f..2f..2fapp", "%2Fetc%2Fhostname", "/opt/tomcat/conf/server.xml",
])
def test_server_files_are_path_traversal(text):
    assert evaluate_path_traversal(event(text)) is not None


@pytest.mark.parametrize("text", [
    "loans/etc/cards", "/etcetera", "bills etc.", "the access log", "/api/v1/accounts/logs", "root/cause", "/users/root", "C: drive",
    "D:/Photos/passport.jpg", "C:\\Users\\asha\\statement.pdf", "my.config file", "/static/config/app.js", "/var iable rate", "opt/out",
    "savings/usr/plan", "report..2024", "login error", "/processing/fee",
])
def test_ordinary_text_is_not_path_traversal(text):
    assert evaluate_path_traversal(event(text)) is None


def test_scanner_name_split_by_zero_width_space():
    assert evaluate_network_recon(event("sql\u200bmap/1.7", key="user_agent"))["rule_name"] == "NETWORK_RECON_SCANNER"


@pytest.mark.parametrize("text", [
    "see section #3", "price -- negotiable", "select a seat from the list", "insert into your calendar", "delete from cart",
    "user=alice&id=42", "/* internal note */ customer called", "O'Brien", "C# developer account", "O&#39;Brien &amp; sons",
    "Invoice%20%2342", "more\u2026/less", "it's 5 -- or 6",
])
def test_ordinary_text_is_not_flagged(text):
    assert [r.__name__ for r in PAYLOAD_RULES if r(event(text))] == []


@pytest.mark.parametrize("text", ["1---", "1Y--", "1N--", "1YN-", "1YNN"])
def test_the_us_privacy_code_is_not_sql_injection(text):
    """Advertising services attach it to requests (IAB "US Privacy String"). It is the version 1 and three of Y, N or -."""
    assert evaluate_sql_injection(event(text)) is None


@pytest.mark.parametrize("text", ["1--", "1 --", "1-- -", "11---", "2---", "1----", "x1---", "1---\n", "1A--", "id=1---", "1' or 1=1---", "1)--"])
def test_a_comment_at_the_end_still_counts(text):
    assert evaluate_sql_injection(event(text))["rule_name"] == "SQL_INJECTION_INDICATOR"


@pytest.mark.parametrize("hostile", ["-" * 50_000 + "x", "-- " * 20_000 + "x", "'" + " " * 50_000 + "x", "'#" * 25_000 + "x",
                                     "select," * 8_000, "' " * 25_000, "&" * 50_000, "%27" * 20_000 + "x",
                                     ";" + " " * 50_000 + "x", "; echo " * 8_000, "; echo " + "a" * 50_000, "for /f \"" * 6_000, "$((" * 15_000,
                                     "net " * 12_000, "\n" * 50_000])
def test_hostile_input_does_not_stall_the_rules(hostile):
    start = time.perf_counter()
    for rule in PAYLOAD_RULES:
        rule(event(hostile))
    assert time.perf_counter() - start < 5


def test_every_rule_name_has_a_tag():
    names = set()
    for path in Path(rules_package.__file__).parent.glob("*.py"):
        names |= set(re.findall(r'"rule_name":\s*"(\w+)"', path.read_text(encoding="utf-8")))
    assert names == set(ATTACK_TAGS)


def test_tags_have_a_valid_form():
    for tag in ATTACK_TAGS.values():
        assert re.fullmatch(r"T\d{4}(\.\d{3})?", tag.technique) and re.fullmatch(r"[a-z]+(-[a-z]+)*", tag.tactic)


def test_detection_exposes_its_tag():
    d = Detection(rule_name="SQL_INJECTION_INDICATOR")
    assert (d.tactic, d.technique) == ("initial-access", "T1190")
    assert Detection(rule_name="UNKNOWN").tactic is None
