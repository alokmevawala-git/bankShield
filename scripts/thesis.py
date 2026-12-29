"""Keeps the numbers in the thesis equal to the result files, and makes the readable versions.

  python scripts/thesis.py check    stops with an error if a number in the text is not the number in the result file
  python scripts/thesis.py write    puts the current numbers into the chapters, then writes thesis.html
  python scripts/thesis.py pdf      the same, then thesis.pdf with Microsoft Edge

In a chapter, a number from a result file stands between two comments that a reader does not see:
  <!--=rq1.diff-->-0.2<!--/-->
The name is explained in facts(). While writing, {{rq1.diff}} is enough; "write" turns it into the form above.
"""
import argparse
import html
import json
import re
import subprocess  # nosec B404
import sys
import tempfile
from pathlib import Path
from statistics import mean

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "scripts")]
FOLDER = ROOT / "docs" / "thesis"
FIELD = re.compile(r"<!--=([\w.+-]+)-->(.*?)<!--/-->", re.S)
# Chapters that report results. Every percentage, p value and "points" there must be a field.
STRICT = ("00-2-abstract", "01-introduction", "05-evaluation", "06-limitations", "08-conclusion")
APPENDICES = ("15-traceability.md", "16-decisions.md")
RESULT_LIKE = re.compile(r"\d(?:\.\d+)?\s?%(?! (?:t )?interval)|\d\.\d+ points|\bp (?:of |= )?0\.\d|[+-]\d+\.\d")
EDGE = ("C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe", "C:/Program Files/Microsoft/Edge/Application/msedge.exe", "/usr/bin/microsoft-edge")


# ---------------------------------------------------------------- numbers
def cells(line):
    return [c.strip() for c in line.strip().strip("|").split("|")]


class Report:
    """The tables of a report, by heading. The report is made from the JSON file by the code of the evaluation itself."""
    def __init__(self, lines):
        self.tables, heading, block = {}, "", []
        for line in [*(lines.splitlines() if isinstance(lines, str) else lines), ""]:
            if line.startswith("|"):
                block.append(cells(line))
                continue
            if block:
                self.tables.setdefault(heading, []).append((block[0], block[2:]))
                block = []
            if line.startswith("#"):
                heading = line.lstrip("# ").strip()

    def rows(self, section, which=0):
        return self.tables[section][which]

    def cell(self, section, row, column, which=0):
        """The value where the first cells of the row are `row` and the column has this name."""
        head, rows = self.rows(section, which)
        row = (row,) if isinstance(row, str) else row
        found = [r for r in rows if tuple(c.strip("*") for c in r[:len(row)]) == row]
        if len(found) != 1:
            raise KeyError(f"{section}: {len(found)} rows {row}")
        return found[0][head.index(column)]


def reports():
    import reproduce
    from eval.significance import sweep_report
    from lab.multiseed import to_markdown
    from load_test import report as load_report
    out = {path.stem: Report(lines) for path, lines in reproduce.reports()}
    s, load = reproduce.read(reproduce.LAB / "p8_sweep.json"), reproduce.read(reproduce.LAB / "p8_load.json")
    out["p8_sweep"] = Report(sweep_report(s["rows"], s["chosen"], s["alerts_alone"], s["alerts_alone_slow"], 0))
    out["p8_load"] = Report(load_report(load))
    for name in ("multiseed_baseline", "multiseed_p8"):
        out[name] = Report(to_markdown(reproduce.read(reproduce.LAB / f"{name}.json")))
    return out


def split(text):
    """'+27.2 (+21.8 to +32.6)' -> '+27.2', '+21.8 to +32.6'"""
    m = re.fullmatch(r"([^(]+?)(?: \((.*)\))?", text)
    return m[1], m[2] or ""


def table(head, rows, right=()):
    return "\n".join(["", "| " + " | ".join(head) + " |", "|" + "|".join("---:" if i in right else "---" for i in range(len(head))) + "|",
                      *("| " + " | ".join(r) + " |" for r in rows), ""])


def pick(source, section, columns, keep=lambda r: True, rename=None, which=0):
    """Some columns and rows of a table of a report."""
    head, rows = source.rows(section, which)
    at = [head.index(c) for c in columns]
    return table([(rename or {}).get(c, c) for c in columns], [[r[i] for i in at] for r in rows if keep(r)], range(1, len(at)) if rename else ())


def facts():
    """Every number and table that the thesis takes from a result file."""
    r, f = reports(), {}
    read = lambda name: json.loads((ROOT / name).read_text(encoding="utf-8"))

    def pair(name, text):
        f[name], f[name + ".ci"] = split(text)

    # RQ1 and RQ2, main tests (lab/results/p8_significance.json, correlation.json, risk.json)
    questions = {"rq1": "RQ1: full engine minus grouping by source IP, BCubed F1", "rq2.alerts": "RQ2: accumulated risk minus alerts alone, attacks found",
                 "rq2.count": "RQ2: accumulated risk minus the simple count, attacks found"}
    for name, q in questions.items():
        pair(name, r["p8_significance"].cell("Main tests", q, "Mean difference"))
        f[name + ".p"] = r["p8_significance"].cell("Main tests", q, "p")
        f[name + ".pc"] = r["p8_significance"].cell("Main tests", q, "p, corrected")
    f["table.main"] = pick(r["p8_significance"], "Main tests", ["Question", "Mean difference", "p", "p, corrected", "Clear at 5%?"])
    f["table.rq1"] = pick(r["p8_significance"], questions["rq1"], ["Stream", "Speed", "Mean difference", "p, corrected", "Clear at 5%?"])

    corr, full, ip = r["correlation"], "full engine", "same source IP"
    for speed in ("fast", "normal", "low-and-slow"):
        for col, key in (("Alerts", "alerts"), ("Incidents", "incidents"), ("Alerts per incident", "per")):
            f[f"load.{speed}.{key}"] = corr.cell("normal load", (speed, full), col)
    rows = [[s, m, *(corr.cell(s, (sp, m), "F1") for sp in ("fast", "normal", "low-and-slow"))]
            for s in ("normal load", "shared addresses", "crowded", "C7")
            for m in ("one incident per alert (before P4)", ip, "all entities, no weak or strong evidence", "without tactic order", full)
            if s != "C7"]
    f["table.f1"] = table(["Stream", "Method", "Fast", "Normal", "Low-and-slow"], rows)
    f["table.workload"] = table(["Speed", "Alerts", "Incidents", "Alerts per incident", "BCubed precision", "BCubed recall"],
                                [[sp, *(corr.cell("normal load", (sp, full), c) for c in ("Alerts", "Incidents", "Alerts per incident", "BCubed precision", "BCubed recall"))]
                                 for sp in ("fast", "normal", "low-and-slow")])

    # Accumulated risk: means over all streams and speeds (lab/results/risk.json)
    risk = read("lab/results/risk.json")["runs"]
    count = next(k for k in risk[0] if k.startswith("simple count"))
    slow = [x for x in risk if x["job"][1] == "low-and-slow"]
    cell_mean = lambda runs, get: mean(mean(get(x) for x in runs if tuple(x["job"][:2]) == c) for c in {tuple(x["job"][:2]) for x in runs})
    found = lambda m: (lambda x: x["alerts_alone"] if m == "alerts" else x[m]["found"])
    names = {"alerts": "Alerts alone", count: "Simple count (5 weak signals in 30 days)", "accumulated risk": "Accumulated risk", "without weak signals": "Without weak signals",
             "without fading": "Without fading", "without tactic diversity": "Without tactic diversity", "without chain context": "Without chain context"}
    rows = []
    for m, label in names.items():
        every, only_slow = f"{100 * cell_mean(risk, found(m)):.1f}%", f"{100 * cell_mean(slow, found(m)):.1f}%"
        false = "0.00" if m == "alerts" else f"{cell_mean(risk, lambda x: x[m]['false']):.2f}"
        rows.append([label, every, only_slow, false])
        key = {"alerts": "alerts", count: "count", "accumulated risk": "risk"}.get(m, m.split()[-1])
        f[f"found.{key}"], f[f"slow.{key}"], f[f"false.{key}"] = every, only_slow, false
    f["table.risk"] = table(["Method", "Attacks found, all speeds", "Attacks found, low-and-slow", "False tickets per run"], rows)
    f["wrongful"] = f"{cell_mean(risk, lambda x: x['accumulated risk']['wrongful']):.2f}"
    f["risk.c7"] = f"{sum(x['accumulated risk']['found'] for x in slow if x['job'][0] == 'C7'):.0f} of {sum(x['job'][0] == 'C7' for x in slow)}"

    # Sweep of the ticket limit
    for limit in ("60", "70"):
        for col, key in (("Attacks found", "found"), ("False tickets per run", "false")):
            f[f"sweep.{limit}.{key}"] = r["p8_sweep"].cell("Accumulated risk", limit, col)

    # Adaptive attackers
    adaptive = r["p8_adaptive"]
    speeds = ("fast", "normal", "low-and-slow")
    for s, key in (("no adaptation", "none"), ("changing addresses", "moving"), ("under the limits", "under"), ("everything at once", "all")):
        for col, m in (("Alerts alone", "alerts"), ("+ simple count", "count"), ("+ accumulated risk", "risk")):
            values = [split(adaptive.cell("Attacks found", (s, sp), col))[0].rstrip("%").removesuffix(".0") for sp in speeds]
            f[f"adaptive.{key}.{m}"] = "/".join(values) + "%"
            for sp, v in zip(speeds, values):
                f[f"adaptive.{key}.{m}.{sp}"] = v + "%"
    f["table.adaptive"] = pick(adaptive, "Attacks found", ["Stream", "Speed", "Alerts alone", "+ simple count", "+ accumulated risk"],
                               lambda x: x[0] in ("no adaptation", "changing addresses", "under the limits", "encoded payloads", "reversed order", "everything at once"))
    f["table.adaptive.f1"] = pick(adaptive, "Grouping", ["Stream", "Speed", "F1, same source IP", "F1, full engine", "Minus same source IP", "Minus engine without tactic order"],
                                  lambda x: x[0] in ("changing addresses", "under the limits", "reversed order"))
    for sp in speeds:
        f[f"order.{sp}"] = split(adaptive.cell("Grouping", ("reversed order", sp), "Minus engine without tactic order"))[0]
        f[f"moving.{sp}"] = split(adaptive.cell("Grouping", ("changing addresses", sp), "Minus same source IP"))[0]

    # Held-out campaigns C2 and C4
    f["table.heldout"] = pick(r["p8_held_out"], "Per attack", ["Stream", "Speed", "C2", "C4"])
    for sp in ("fast", "low-and-slow"):
        for col, key in (("F1, same source IP", "ip"), ("F1, full engine", "engine")):
            f[f"heldout.{sp}.{key}"] = split(r["p8_held_out"].cell("Grouping", ("held-out", sp), col))[0]

    # Version 2
    v2 = r["p8_correlation_v2_final"]
    for attacks, a in (("new attacks", "new"), ("known attacks, new seeds", "known")):
        for other, o in (("version 1", "v1"), ("same source IP", "ip")):
            pair(f"v2.{a}.{o}", v2.cell("Main tests", (attacks, other), "Difference"))
            f[f"v2.{a}.{o}.p"] = v2.cell("Main tests", (attacks, other), "p, corrected")
    for sp in speeds:
        for col, key in (("same source IP", "ip"), ("version 1", "v1"), ("version 2", "v2")):
            f[f"v2.{sp}.{key}"] = split(v2.cell("Per stream", ("new attacks", sp), col))[0]
    f["table.v2"] = pick(v2, "Per stream", ["Stream", "Speed", "same source IP", "version 1", "version 2", "Version 2 minus 1"],
                         lambda x: x[0] in ("new attacks", "normal load", "shared addresses", "crowded", "bank cases", "changing addresses", "reversed order"))
    f["v2.bank.ip"] = split(v2.cell("Per stream", ("bank cases", "low-and-slow"), "same source IP"))[0]
    f["v2.bank.v2"] = split(v2.cell("Per stream", ("bank cases", "low-and-slow"), "version 2"))[0]

    # Payload rules (eval/results)
    first, last, test = (read(f"eval/results/{n}.json") for n in ("baseline", "p8_path", "p8_final_test"))
    pc = lambda x: f"{100 * x:.1f}%"
    ci = lambda x: f"{100 * x[0]:.1f} to {100 * x[1]:.1f}"
    for name, d in (("base", first), ("dev", last), ("test", test)):
        for part in ("all", "public", "author"):
            m = d["any_rule"][part]
            f[f"{name}.{part}"], f[f"{name}.{part}.ci"], f[f"{name}.{part}.n"] = pc(m["recall"]), ci(m["recall_ci95"]), str(m["tp"] + m["fn"])
        m = d["any_rule"]["all"]
        f[f"{name}.flagged"] = f"{m['fp']} of {m['fp'] + m['tn']}"
    rows = [[label, *(x for d in (first, last, test) for x in (pc(d["rules"][k]["all"]["recall"]), f"{d['rules'][k]['all']['fp']} of {d['n_benign']}"))]
            for k, label in (("SQL_INJECTION_INDICATOR", "SQL injection"), ("COMMAND_INJECTION_EXPLOIT", "Command injection"),
                             ("PATH_TRAVERSAL_INDICATOR", "Path traversal"), ("NETWORK_RECON_SCANNER", "Scanner name"))]
    rows.append(["Any rule", *(x for d in ("base", "dev", "test") for x in (f[f"{d}.all"], f[f"{d}.flagged"]))])
    f["table.payload"] = table(["Rule", "First rules: found", "ordinary flagged", "Final rules: found", "ordinary flagged", "Test split: found", "ordinary flagged"], rows)

    # False alarms on public traffic
    wcp = read("eval/results/wcp_false_alarms.json")
    labels = {"SQL_INJECTION_INDICATOR": "SQL injection", "COMMAND_INJECTION_EXPLOIT": "Command injection", "PATH_TRAVERSAL_INDICATOR": "Path traversal",
              "NETWORK_RECON_SCANNER": "Scanner name", "ANY RULE": "At least one"}
    f["table.wcp"] = table(["Rule", "False alarms", "Per 10,000 requests", "95% interval, by website"],
                           [[n, f"{w['false_alarms']:,}", f"{w['per_10000']:.1f}", "none seen" if not w["false_alarms"] else "{:.1f} to {:.1f}".format(*w["ci95_by_website"])]
                            for k, n in labels.items() for w in [wcp["main"][k]]])
    w = wcp["main"]["ANY RULE"]
    f["wcp"], f["wcp.ci"], f["wcp.n"] = f"{w['per_10000']:.0f}", "{:.0f} to {:.0f}".format(*w["ci95_by_website"]), f"{w['of']:,}"
    f["wcp.share"], f["wcp.bodies"] = f"{100 * w['false_alarms'] / w['of']:.1f}%", f"{wcp['bodies']['ANY RULE']['per_10000']:.0f}"

    # AIT-ADS, grouping
    ads, alone, ours = r["ait_ads_final"], "Each recording alone", "version 2 + machines"
    for m, key in ((ours, "ours"), ("same machine, 1 h", "machine"), ("time only, 15 min, routine apart", "time"), ("time only, 15 min", "plaintime"), ("version 1", "v1"), ("version 2", "v2")):
        f[f"ads.{key}"] = ads.cell(alone, m, "F1")
    pair("ads.main", ads.cell(alone, "same machine, 1 h", f"{ours} minus this, F1"))
    pair("ads.time.diff", ads.cell(alone, "time only, 15 min, routine apart", f"{ours} minus this, F1"))
    f["table.ads"] = pick(ads, alone, ["Method", "F1", "Precision", "Recall", "Incidents per recording", f"{ours} minus this, F1"], rename={f"{ours} minus this, F1": "Ours with machines minus this"})
    from eval.significance import sign_flip
    group = read("eval/results/ait_ads_final.json")
    import ait_ads_eval
    import ait_ads_risk
    text = ait_ads_eval.report(group["results"], group["scenarios"]) + ait_ads_risk.report(*(lambda a: (a["results"], a["scenarios"]))(read("eval/results/ait_ads_risk_final.json")))
    f["ads.p"], f["auroc.p"] = re.findall(r"sign-flip test p = (0\.\d+)", text)
    assert sign_flip([1.0] * 6) == 2 / 2 ** 6  # the smallest possible p with six pairs, named in the text
    f["six.pmin"] = f"{2 / 2 ** 6:.3f}"

    # AIT-ADS, order of alerts
    order = r["ait_ads_risk_final"]
    for m, key in (("ours with machines", "ours"), ("published, past only", "published"), ("routine alerts last, then rule level", "routine"), ("rarity only, past only", "rarity"),
                   ("published, looks 12 h ahead", "ahead"), ("ours as it was", "asitwas")):
        f[f"auroc.{key}"] = order.cell("All methods", m, "AUROC")
    pair("auroc.diff", order.cell("All methods", "published, past only", "ours with machines minus this, AUROC"))
    f["table.auroc"] = pick(order, "All methods", ["Method", "AUROC", "Attack in the top 10%", "Attack in the top 1%", "ours with machines minus this, AUROC"],
                            rename={"ours with machines minus this, AUROC": "Ours with machines minus this"})

    # Load
    load = r["p8_load"]
    f["table.load"] = pick(load, "Sending events", ["Traffic", "Senders", "Events per second", "Median ms", "p95 ms"], lambda x: x[1] == "on, empty list", rename={"Traffic": "Traffic"})
    for n in ("1", "4", "16"):
        f[f"load.{n}"] = split(load.cell("Sending events", ("lab mix", "on, empty list", n), "Events per second"))[0]
        f[f"load.{n}.p95"] = f"{float(load.cell('Sending events', ('lab mix', 'on, empty list', n), 'p95 ms')):.0f}"
    on, off = (float(load.cell("Cost of the block check", ("no login (401)", c), "Median ms")) for c in ("on, empty list", "off"))
    f["load.check"] = f"{on - off:.1f}"

    # Coverage before and after (multiseed)
    before, after = r["multiseed_baseline"], r["multiseed_p8"]
    head = "Events detected"
    f["table.coverage"] = table(["Campaign", *(f"{w}, {sp}" for sp in speeds for w in ("First rules", "Final rules"))],
                                [[c, *(split(x.cell("development campaigns", (c, sp), head))[0] for sp in speeds for x in (before, after))] for c in ("C1", "C3", "C5", "C6")])
    return f


# ---------------------------------------------------------------- chapters
def chapters():
    return sorted(FOLDER.glob("[0-9][0-9]-*.md")) + [ROOT / "docs" / name for name in APPENDICES]


def fill(text, f):
    text = re.sub(r"\{\{([\w.+-]+)\}\}", r"<!--=\1--><!--/-->", text)

    def value(m):
        if m[1] not in f:
            raise SystemExit(f"Unknown name in the text: {m[1]}")
        return f"<!--={m[1]}-->{f[m[1]]}<!--/-->"
    return FIELD.sub(value, text)


def problems(f=None):
    """What is wrong in the chapters: numbers that differ from the result files, and results typed by hand."""
    f, out = f or facts(), []
    for path in chapters():
        text = path.read_text(encoding="utf-8")
        for name, now in FIELD.findall(text):
            if f.get(name) != now:
                out.append(f"{path.name}: {name} is {now.strip()[:80]!r}, the result file says {str(f.get(name)).strip()[:80]!r}")
        if "{{" in text:
            out.append(f"{path.name}: a number was not filled in, run 'write'")
        if path.stem in STRICT:
            for n, line in enumerate(FIELD.sub(lambda m: "\n" * m[0].count("\n"), text).splitlines(), 1):
                out += [f"{path.name}:{n}: result typed by hand: {line[max(0, m.start() - 30):m.end() + 10]!r}" for m in RESULT_LIKE.finditer(line) if "<!--fixed-->" not in line]
        for target in re.findall(r"\]\(([^)#\s]+)", text):
            if not target.startswith("http") and not (path.parent / target).exists():
                out.append(f"{path.name}: link to a missing file: {target}")
    return out


# ---------------------------------------------------------------- HTML
def inline(text):
    keep = []

    def store(s):
        keep.append(s)
        return f"\0{len(keep) - 1}\0"
    text = re.sub(r"`([^`]+)`", lambda m: store("<code>" + re.sub(r"([/_])", r"\1<wbr>", html.escape(m[1])) + "</code>"), text)
    text = html.escape(re.sub(r"<!--.*?-->", "", text), quote=False)
    text = re.sub(r"\[([^\]]+)\]\(([^)\s]+)\)", lambda m: store(f'<a href="{html.escape(m[2])}">') + m[1] + "</a>", text)
    text = re.sub(r"(?<![\w\"=>])(https?://[^\s<>)]+[^\s<>).,;])", lambda m: store(f'<a href="{m[1]}">{m[1]}</a>'), text)
    text = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<![\w*])\*([^*\s][^*]*)\*", r"<em>\1</em>", text)
    text = re.sub(r"\[(\d+(?:, \d+)*)\]", lambda m: "[" + ", ".join(f'<a class="ref" href="#ref-{n}">{n}</a>' for n in m[1].split(", ")) + "]", text)
    while "\0" in text:
        text = re.sub(r"\0(\d+)\0", lambda m: keep[int(m[1])], text)
    return text


def to_html(source, slug, contents):
    """The small part of Markdown that the chapters use."""
    source = re.sub(r"<!--.*?-->", "", source.replace("\r\n", "\n"), flags=re.S)
    lines, out, i = source.split("\n"), [], 0
    while i < len(lines):
        line = lines[i]
        if m := re.match(r"(#{1,4}) (.*)", line):
            anchor = f"{slug}-{len(contents)}"
            contents.append((len(m[1]), re.sub(r"[*`]", "", m[2]), anchor))
            out.append(f'<h{len(m[1])} id="{anchor}">{inline(m[2])}</h{len(m[1])}>')
        elif line.startswith("```"):
            j = next(k for k in range(i + 1, len(lines)) if lines[k].startswith("```"))
            out.append("<pre><code>" + html.escape("\n".join(lines[i + 1:j])) + "</code></pre>")
            i = j
        elif m := re.match(r"!\[(.*?)\]\((.*?)\)", line):
            svg = (FOLDER / m[2]).read_text(encoding="utf-8")
            out.append(f"<figure>{re.sub(r'^<[?]xml.*?[?]>', '', svg)}<figcaption>{inline(m[1])}</figcaption></figure>")
        elif line.startswith("|"):
            j = i
            while j < len(lines) and lines[j].startswith("|"):
                j += 1
            head, align, rows = cells(line), cells(lines[i + 1]), [cells(x) for x in lines[i + 2:j]]
            style = [' class="num"' if a.endswith(":") else "" for a in align]
            row = lambda r, tag: "<tr>" + "".join(f"<{tag}{s}>{inline(c)}</{tag}>" for c, s in zip(r, style)) + "</tr>"
            wide = " wide" if len(head) > 5 else ""
            out.append(f'<div class="scroll"><table class="t{wide}"><thead>{row(head, "th")}</thead><tbody>' + "".join(row(r, "td") for r in rows) + "</tbody></table></div>")
            i = j - 1
        elif m := re.match(r"(- |\d+\. )", line):
            tag, items = ("ul" if m[1] == "- " else "ol"), []
            while i < len(lines) and lines[i].strip():
                if n := re.match(r"(?:- |\d+\. )(.*)", lines[i]):
                    items.append(n[1])
                else:
                    items[-1] += " " + lines[i].strip()
                i += 1
            out.append(f"<{tag}>" + "".join(f"<li>{inline(x)}</li>" for x in items) + f"</{tag}>")
            i -= 1
        elif m := re.match(r"\[(\d+)\] (.*)", line):  # a reference
            out.append(f'<p class="entry" id="ref-{m[1]}"><span>[{m[1]}]</span> {inline(m[2])}</p>')
        elif line.startswith("> "):
            quote = []
            while i < len(lines) and lines[i].startswith(">"):
                quote.append(lines[i].lstrip("> "))
                i += 1
            out.append(f"<blockquote>{inline(' '.join(quote))}</blockquote>")
            i -= 1
        elif line.strip():
            text = []
            while i < len(lines) and lines[i].strip() and not re.match(r"#|\||```|- |> |!\[", lines[i]):
                text.append(lines[i].strip())
                i += 1
            out.append(f"<p>{inline(' '.join(text))}</p>")
            i -= 1
        i += 1
    return "\n".join(out)


STYLE = """
@page{size:A4;margin:25mm 22mm 22mm 30mm;@bottom-center{content:counter(page);font:10pt Cambria,Georgia,serif}}
@page:first{@bottom-center{content:""}}
*{box-sizing:border-box}
body{margin:0;background:#fff;color:#1a1f26;font:11.5pt/1.45 Cambria,Georgia,"Times New Roman",serif}
main{max-width:175mm;margin:0 auto;padding:24px 16px}
h1,h2,h3,h4{line-height:1.25;color:#12284c;break-after:avoid;text-wrap:balance}
h1{font-size:20pt;margin:0 0 14pt}h2{font-size:14.5pt;margin:20pt 0 6pt}h3{font-size:12.5pt;margin:15pt 0 4pt}
section{break-before:page;padding-top:18px}
p,li{margin:6pt 0;orphans:3;widows:3}a{color:#1b4f9c;text-decoration:none;overflow-wrap:anywhere}
code{font:.86em Consolas,monospace;overflow-wrap:anywhere}
pre{border:1px solid #cdd5df;padding:9pt;overflow-x:auto;break-inside:avoid;line-height:1.35}pre code{overflow-wrap:normal}
.scroll{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:9pt 0;font-size:9.5pt;line-height:1.35}
th,td{text-align:left;vertical-align:top;padding:4pt 7pt 4pt 0;border-bottom:1px solid #d5dce5}th{border-bottom:1.5px solid #12284c}
.wide{font-size:8.5pt}.num{text-align:right}tr{break-inside:avoid}thead{display:table-header-group}
blockquote{margin:9pt 0;padding:2pt 0 2pt 12pt;border-left:3px solid #7f96b8}
figure{margin:14pt 0;break-inside:avoid}figure svg{width:100%;height:auto}figcaption{font-size:10pt;color:#465467;margin-top:4pt}
.entry{padding-left:30pt;text-indent:-30pt}.entry span{display:inline-block;width:30pt;text-indent:0}
.contents{list-style:none;padding:0}.contents .l1{margin-top:9pt;font-weight:bold}.contents .l2{padding-left:18pt}
.title h1{font-size:25pt;margin-top:36mm}
"""


def build():
    contents, parts = [], []
    for path in chapters():
        body = to_html(path.read_text(encoding="utf-8"), path.stem, contents)
        parts.append((path.stem, body))
    listing = '<section><h1>Contents</h1><ul class="contents">' + "".join(
        f'<li class="l{level}"><a href="#{a}">{html.escape(t)}</a></li>' for level, t, a in contents if level <= 2 and not a.startswith("00-1")) + "</ul></section>"
    first = "".join(f'<section class="{"title" if "title" in stem else "chapter"}">{body}</section>' for stem, body in parts[:1])
    rest = "".join(f'<section class="chapter">{body}</section>' for _, body in parts[1:])
    page = ('<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
            f"<title>BankShield thesis</title><style>{STYLE}</style></head><body><main>{first}{listing}{rest}</main></body></html>\n")
    (FOLDER / "thesis.html").write_text(page, encoding="utf-8", newline="\n")
    return page


def pdf():
    edge = next((e for e in EDGE if Path(e).exists()), None)
    if not edge:
        raise SystemExit("Microsoft Edge was not found. Open thesis.html in a browser and print it to PDF.")
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as profile:
        subprocess.run([edge, "--headless", "--disable-gpu", f"--user-data-dir={profile}", "--no-pdf-header-footer",  # nosec B603
                        f"--print-to-pdf={FOLDER / 'thesis.pdf'}", (FOLDER / "thesis.html").as_uri()], check=True, capture_output=True, timeout=120)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("mode", choices=["check", "write", "pdf", "names"])
    mode = ap.parse_args().mode
    f = facts()
    sys.stdout.reconfigure(encoding="utf-8")
    if mode == "names":
        print("\n".join(f"{k} = {v}" for k, v in f.items() if not k.startswith("table.")))
        return
    if mode in ("write", "pdf"):
        for path in chapters():
            path.write_text(fill(path.read_text(encoding="utf-8"), f), encoding="utf-8", newline="\n")
        build()
    if mode == "pdf":
        pdf()
    bad = problems(f)
    print("\n".join(bad) or f"{sum(len(FIELD.findall(p.read_text(encoding='utf-8'))) for p in chapters())} numbers and tables agree with the result files.")
    raise SystemExit(1 if bad else 0)


if __name__ == "__main__":
    main()
