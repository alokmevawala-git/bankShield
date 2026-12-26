"""Download the public payload files named below into eval/external/raw/ (git-ignored) and write a manifest.

Every repo is pinned to a commit SHA, so the same bytes come back each time. Files are plain text and are
only ever read as strings; nothing here executes them. Licences are recorded in eval/DATA_SOURCES.md.

Run:  backend\\.venv-win\\Scripts\\python -m eval.fetch_public
"""
import hashlib
import json
import sys
import urllib.parse
import urllib.request
from pathlib import Path

RAW = Path(__file__).resolve().parent / "external" / "raw"

SOURCES = {
    "seclists": {
        "repo": "danielmiessler/SecLists", "sha": "2a00d9c9a9aa4055e66d7dd0998dde87bad58e96", "license": "MIT",
        "files": [
            "Fuzzing/Databases/SQLi/Generic-SQLi.txt",
            "Fuzzing/Databases/SQLi/Generic-BlindSQLi.fuzzdb.txt",
            "Fuzzing/Databases/SQLi/quick-SQLi.txt",
            "Fuzzing/Databases/SQLi/SQLi-Polyglots.txt",
            "Fuzzing/Databases/SQLi/sqli.auth.bypass.txt",
            "Fuzzing/Databases/SQLi/MySQL-SQLi-Login-Bypass.fuzzdb.txt",
            "Fuzzing/Databases/SQLi/MSSQL.fuzzdb.txt",
            "Fuzzing/Databases/SQLi/Oracle.fuzzdb.txt",
            "Fuzzing/LFI/LFI-Jhaddix.txt",
            "Fuzzing/LFI/LFI-LFISuite-pathtotest.txt",
            "Fuzzing/LFI/LFI-linux-and-windows_by-1N3@CrowdShield.txt",
            "Fuzzing/command-injection-commix.txt",
        ],
    },
    "payloadsallthethings": {
        "repo": "swisskyrepo/PayloadsAllTheThings", "sha": "22a2a5f0a3016efd5ecf83d77512d5db2d01ce0a", "license": "MIT",
        "files": [
            "SQL Injection/Intruder/Auth_Bypass.txt",
            "SQL Injection/Intruder/Auth_Bypass2.txt",
            "SQL Injection/Intruder/Generic_ErrorBased.txt",
            "SQL Injection/Intruder/Generic_TimeBased.txt",
            "SQL Injection/Intruder/Generic_UnionSelect.txt",
            "SQL Injection/Intruder/SQLi_Polyglots.txt",
            "Directory Traversal/Intruder/directory_traversal.txt",
            "Directory Traversal/Intruder/deep_traversal.txt",
            "Directory Traversal/Intruder/traversals-8-deep-exotic-encoding.txt",
            "Command Injection/Intruder/command-execution-unix.txt",
            "Command Injection/Intruder/command_exec.txt",
        ],
    },
    "coreruleset": {
        "repo": "coreruleset/coreruleset", "sha": "f6d2825d3195a7498a22e1e6f78e42d2fc143a1c", "license": "Apache-2.0",
        "dirs": [  # every .yaml in these folders; listed through the GitHub API at the pinned commit
            "tests/regression/tests/REQUEST-942-APPLICATION-ATTACK-SQLI",
            "tests/regression/tests/REQUEST-932-APPLICATION-ATTACK-RCE",
            "tests/regression/tests/REQUEST-930-APPLICATION-ATTACK-LFI",
        ],
    },
}


def _get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "bankshield-corpus-fetch"})
    with urllib.request.urlopen(req, timeout=60) as r:  # fixed https addresses  # nosec B310
        return r.read()


def _list_dir(repo, sha, path):
    api = f"https://api.github.com/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={sha}"
    return [f["path"] for f in json.loads(_get(api)) if f["type"] == "file" and f["name"].endswith(".yaml")]


def main():
    manifest = {}
    for name, src in SOURCES.items():
        paths = list(src.get("files", []))
        for d in src.get("dirs", []):
            paths += _list_dir(src["repo"], src["sha"], d)
        entries = []
        for p in paths:
            url = f"https://raw.githubusercontent.com/{src['repo']}/{src['sha']}/{urllib.parse.quote(p)}"
            data = _get(url)
            out = RAW / name / p
            out.parent.mkdir(parents=True, exist_ok=True)
            out.write_bytes(data)
            entries.append({"path": p, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
            print(f"{name}: {p} ({len(data)} bytes)")
        manifest[name] = {"repo": src["repo"], "commit": src["sha"], "license": src["license"], "files": entries}
    (RAW.parent / "manifest.json").write_text(json.dumps(manifest, indent=1) + "\n", encoding="utf-8")
    total = sum(e["bytes"] for m in manifest.values() for e in m["files"])
    print(f"\n{sum(len(m['files']) for m in manifest.values())} files, {total / 1024:.0f} KB -> {RAW}")


if __name__ == "__main__":
    sys.exit(main())
