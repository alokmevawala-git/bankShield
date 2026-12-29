"""The thesis, the traceability matrix and the demo script must agree with the project."""
import re
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import reproduce  # noqa: E402
import thesis  # noqa: E402

LOCAL_ONLY = {"run", "audit-digests"}  # made on each computer and not in Git, for example the recording of the demo
FIRST_PARTS = {p.name for p in ROOT.iterdir()} - LOCAL_ONLY


def paths_in(text):
    return [t for t in re.findall(r"`([\w./-]+)`", text) if "/" in t and t.split("/")[0] in FIRST_PARTS]


def test_numbers_of_the_thesis_equal_the_result_files():
    assert thesis.problems() == []


def test_a_wrong_number_is_noticed():
    facts = dict(thesis.facts())
    facts["rq1.p"] = "0.001"
    assert any("rq1.p" in p for p in thesis.problems(facts))


@pytest.mark.parametrize("name", ["docs/15-traceability.md", "docs/16-decisions.md", "docs/17-demo-script.md", "docs/thesis/04-implementation.md", "docs/thesis/05-evaluation.md"])
def test_every_named_path_exists(name):
    text = (ROOT / name).read_text(encoding="utf-8")
    assert [p for p in paths_in(text) if not (ROOT / p).exists()] == []


def test_every_requirement_is_in_the_matrix():
    design = (ROOT / "docs/thesis/03-design.md").read_text(encoding="utf-8")
    matrix = (ROOT / "docs/15-traceability.md").read_text(encoding="utf-8")
    wanted = re.findall(r"^\| (R\d+) \|", design, re.M)
    assert len(wanted) == 9
    assert re.findall(r"^\| (R\d+) \|", matrix, re.M) == wanted


def test_references_are_complete_and_all_used():
    chapters = {p.stem: p.read_text(encoding="utf-8") for p in thesis.chapters()}
    listed = {int(n) for n in re.findall(r"^\[(\d+)\] ", chapters.pop("09-references"), re.M)}
    used = {int(n) for text in chapters.values() for group in re.findall(r"\[(\d+(?:, \d+)*)\](?!\()", text) for n in group.split(", ")}
    assert listed == set(range(1, len(listed) + 1))
    assert used == listed


def test_reproduce_notices_a_changed_value():
    old = {"a": [1.0, {"f1": 0.5}], "git_sha": "x"}
    assert list(reproduce.differences(old, {"a": [1.0, {"f1": 0.5}], "git_sha": "y"})) == []
    assert len(list(reproduce.differences(old, {"a": [1.0, {"f1": 0.6}], "git_sha": "x"}))) == 1


def test_stored_report_tables_follow_from_stored_numbers():
    assert reproduce.check_reports() == []
