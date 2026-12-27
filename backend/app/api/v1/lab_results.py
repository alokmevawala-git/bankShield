"""The saved results of the lab, read-only (P7.5). Only the files listed here can be read."""
from pathlib import Path
from typing import NamedTuple

from fastapi import APIRouter, Depends, HTTPException

from app.core.deps import require_roles

router = APIRouter(prefix="/lab-results", tags=["Lab Results"], dependencies=[Depends(require_roles(["analyst", "manager", "administrator"]))])
FOLDER = Path(__file__).resolve().parents[4] / "lab" / "results"


class Report(NamedTuple):
    title: str
    question: str
    charts: tuple = ()


REPORTS = {
    "p8_correlation_v2_final": Report("Grouping: version 1 and 2", "Do the additions for banking group alerts better on new attacks?"),
    "p8_held_out": Report("Held-out attacks", "Does it find two attacks that no rule was tuned on?"),
    "p8_significance": Report("Significance", "Which differences are more than chance?"),
    "risk": Report("Accumulated risk", "Does risk that builds up find slow attacks that single alerts miss?"),
    "p8_sweep": Report("Ticket limit", "What if the limit for a ticket were higher or lower?", ("p8_sweep.svg", "p8_precision_recall.svg")),
    "p8_adaptive": Report("Attackers who adapt", "What if attackers know the rules?"),
    "correlation": Report("Grouping: version 1", "Does correlation group alerts better than simpler methods?"),
    "p8_load": Report("Load", "How many events per second does it take?"),
}


@router.get("")
def list_reports():
    return [{"id": i, "title": r.title, "question": r.question} for i, r in REPORTS.items() if (FOLDER / f"{i}.md").is_file()]


@router.get("/{report_id}")
def read_report(report_id: str):
    """The report as Markdown, with its charts as SVG text."""
    report = REPORTS.get(report_id)
    if not report or not (FOLDER / f"{report_id}.md").is_file():
        raise HTTPException(status_code=404, detail="No such lab result")
    return {"id": report_id, "title": report.title, "question": report.question, "markdown": (FOLDER / f"{report_id}.md").read_text(encoding="utf-8"),
            "charts": [(FOLDER / c).read_text(encoding="utf-8") for c in report.charts if (FOLDER / c).is_file()]}
