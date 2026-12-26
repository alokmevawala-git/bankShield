import re
from typing import Optional, Dict, Any
from app.detection.normalizer import first_match, shell_views
from app.models.telemetry import SecurityEvent

# Widened in P3.10 from general knowledge of Unix and Windows shells and the training split only.
# Names that hardly occur in ordinary text: enough on their own after a shell operator.
_COMMANDS = (
    r"cat|ls|whoami|uname|nc|ncat|netcat|socat|bash|sh|zsh|ksh|csh|curl|wget|chmod|chown|chgrp|sudo|rm|rmdir|mkdir|mv|cp|ln|"
    r"ifconfig|ipconfig|netstat|nslookup|traceroute|tracert|tcpdump|nmap|telnet|tftp|scp|sftp|rsync|awk|gawk|sed|grep|egrep|"
    r"xxd|base64|xargs|mkfifo|gcc|systemctl|crontab|pkill|killall|printenv|printf|hostname|useradd|usermod|lsof|vi|vim|"
    r"cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|iex|iwr|certutil|bitsadmin|wmic|rundll32|regsvr32|mshta|cscript|wscript|schtasks|"
    r"tasklist|taskkill|systeminfo|dsquery|net\s+(?:user|localgroup|view|share)"
)
# Short names that are also ordinary abbreviations: only at the end of a command or before an option or a drive.
_SHORT = r"(?:id|ps|pwd|env|dir)(?=\s*(?:$|[;|&`)<\"'#\\\n-]|[a-z]:\\))"
# Names that are also ordinary words: only with an argument that looks like a shell argument.
_WORDS = r"echo|ping|find|sort|head|tail|more|type|copy|date|time|touch|cut|dig|host|kill|who|last|tee|node|perl|php|python\d?|ruby|ssh|ftp|docker|tar"
_ARGUMENT = r"\s+(?:--?[a-z]|/[a-z]|/\s+-|\$[a-z({]|%[a-z]|[a-z]:\\|\d{1,3}(?:\.\d{1,3}){3}|[\w./-]{1,80}\.(?:py|sh|pl|rb|php|exe|ps1|bat|txt|ini|conf)\b)"
# "&id=42" is the next query parameter, not a command.
_COMMAND = rf"(?:(?:{_COMMANDS})\b(?!\s*[=:])|{_SHORT}|(?:{_WORDS}){_ARGUMENT}|sleep\s+\d)"

CMD_INJECTION_PATTERNS = [
    # A command after an operator: ; | & newline ` $(
    rf"(?i)(?:[;|&`\n]|\$\()[\s\"'@({{]{{0,8}}{_COMMAND}",
    # A command by its full path
    rf"(?i)/(?:usr/(?:local/)?)?s?bin/(?:{_COMMANDS}|{_WORDS}|id|ps|pwd|env|dash)\b",
    # Functions that run a command. "operating system (Windows)" has a space and no quote.
    r"(?i)\b(?:shell_exec|passthru|proc_open|pcntl_exec|popen)\(",
    r"(?i)\b(?:system|exec)\(\s*[\"'`$]",
    r"\$\(\(\s*\d+\s*[-+*/%]\s*\d",          # shell arithmetic, a common probe: $((37+88))
    r"(?i)<!--\s*#\s*exec\b",                   # server-side include
    r"\(\)\s*\{\s*:",                          # Shellshock, fork bomb
    r"(?i)\bfor\s+(?:/[a-z]\s+(?:\"[^\"]{0,80}\"\s+)?)?%{1,2}[a-z]\s+in\s*\(",  # Windows batch loop
    r"(?i)(python\d?\s+-c\s+[\'\"]\s*import\s+(?:socket|pty|subprocess|os))",
    r"(?i)(bash\s+-i\s+>&|\/dev\/tcp\/\d+)",
]

COMPILED_CMD_PATTERNS = [re.compile(p) for p in CMD_INJECTION_PATTERNS]

def evaluate_command_injection(event: SecurityEvent, _db=None) -> Optional[Dict[str, Any]]:
    """
    Inspects URL resource path, queries, and payload parameters for Remote Code Execution (RCE)
    and OS command injection metacharacters.
    """
    match = first_match(event, COMPILED_CMD_PATTERNS, shell_views)
    matched_text = match.group(0)[:50] if match else ""

    if match or event.event_type in ("command_injection", "rce_attempt", "shell_execution"):
        return {
            "rule_name": "COMMAND_INJECTION_EXPLOIT",
            "severity": "critical",
            "confidence_score": 0.95,
            "description": (
                f"Malicious OS shell execution attempt matched: '{matched_text or event.event_type}' "
                f"targeting resource '{event.resource}' from IP {event.source_ip}."
            )
        }

    return None

