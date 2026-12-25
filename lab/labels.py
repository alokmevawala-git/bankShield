"""Ground-truth labels and run manifest."""
import hashlib
import json
import platform
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def git_sha():
    try:
        return subprocess.check_output(["git", "rev-parse", "--short", "HEAD"], cwd=ROOT, text=True, stderr=subprocess.DEVNULL).strip()
    except Exception:
        return "unknown"


def write_run(out_dir: Path, events, labels, args: dict):
    """events: list of dicts with lab_id; labels: dict lab_id -> label. Deterministic: no wall-clock values."""
    out_dir.mkdir(parents=True, exist_ok=True)
    ev_path = out_dir / "events.jsonl"
    ev_path.write_text("\n".join(json.dumps(_ser(e), sort_keys=True) for e in events) + "\n", encoding="utf-8")
    (out_dir / "labels.json").write_text(json.dumps(labels, indent=1, sort_keys=True) + "\n", encoding="utf-8")
    n_attack = sum(1 for v in labels.values() if v["attack"])
    manifest = {"args": args, "git_sha": git_sha(), "python": platform.python_version(),
                "n_events": len(events), "n_attack_events": n_attack, "n_benign_events": len(events) - n_attack,
                "events_sha256": hashlib.sha256(ev_path.read_bytes()).hexdigest(),
                "note": "Event-level lab: generates labeled events only. It is not an attack on a live bank application."}
    (out_dir / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def _ser(e):
    d = dict(e)
    d["timestamp"] = e["timestamp"].isoformat()
    return d


def read_run(out_dir: Path):
    from datetime import datetime
    events = []
    for line in (out_dir / "events.jsonl").read_text(encoding="utf-8").splitlines():
        if line.strip():
            e = json.loads(line)
            e["timestamp"] = datetime.fromisoformat(e["timestamp"])
            events.append(e)
    return events, json.loads((out_dir / "labels.json").read_text(encoding="utf-8"))
