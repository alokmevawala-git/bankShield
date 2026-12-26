"""docs/14-threat-model.md names a test for most defences. A renamed or deleted test must not leave an empty promise there."""
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_every_test_named_in_the_threat_model_exists():
    named = set(re.findall(r"`(test_\w+)`", (ROOT / "docs" / "14-threat-model.md").read_text(encoding="utf-8")))
    files = [f for folder in ("backend", "demobank", "attacks") for f in (ROOT / folder / "tests").glob("test_*.py")]
    defined = {name for f in files for name in re.findall(r"^def (test_\w+)", f.read_text(encoding="utf-8"), re.M)}
    assert len(named) > 50 and named <= defined, named - defined
