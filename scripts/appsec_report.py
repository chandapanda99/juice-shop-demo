#!/usr/bin/env python3
"""
Turn the raw scanner output of the AppSec scan into a shareable report.

Reads every file in --results:
  *.sarif            SAST: Semgrep, Gitleaks, CodeQL (any SARIF 2.1.0 producer works)
  osv-scanner.json   SCA: OSV-Scanner (package, version, fixed version, CVSS)

Writes to --out:
  report.html    self-contained, styled; open in a browser or print to PDF
  report.md      the same report as Markdown
  findings.csv   one row per finding (opens in Excel)
  findings.json  machine-readable
and, with --summary, appends a shorter Markdown version to the GitHub Actions job summary.

Standard library only.  Usage:
  python3 scripts/appsec_report.py --results results --out appsec-report [--summary "$GITHUB_STEP_SUMMARY"]
"""

import argparse
import csv
import datetime as dt
import glob
import html
import json
import os
from collections import Counter, defaultdict

SEVERITIES = ["critical", "high", "medium", "low", "info"]
SUMMARY_ROWS = 25  # top findings per section in the job summary
HTML_ROWS_PER_TYPE = 2500  # safety cap for very large result sets


def cvss_band(score):
    try:
        s = float(score)
    except (TypeError, ValueError):
        return None
    if s >= 9.0:
        return "critical"
    if s >= 7.0:
        return "high"
    if s >= 4.0:
        return "medium"
    if s > 0:
        return "low"
    return "info"


def clean_path(uri, workspace):
    if not uri:
        return ""
    for prefix in ("file://",):
        if uri.startswith(prefix):
            uri = uri[len(prefix):]
    if workspace and uri.startswith(workspace.rstrip("/") + "/"):
        uri = uri[len(workspace.rstrip("/")) + 1:]
    return uri.lstrip("./") if uri.startswith("./") else uri


# SARIF (SAST)
def parse_sarif(path, workspace):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    findings = []
    for run in data.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool = driver.get("name", os.path.basename(path))
        if tool.lower().startswith("semgrep"):
            tool = "Semgrep"
        elif tool.lower() == "gitleaks":
            tool = "Gitleaks"
        rules = {}
        for i, r in enumerate(driver.get("rules", []) or []):
            rules[r.get("id")] = r
            rules[i] = r
        for res in run.get("results", []) or []:
            rule = rules.get(res.get("ruleId")) or rules.get(res.get("ruleIndex"), {}) or {}
            props = rule.get("properties", {}) or {}
            sev = cvss_band(props.get("security-severity"))
            if sev is None:
                level = res.get("level") or (rule.get("defaultConfiguration", {}) or {}).get("level")
                if tool == "Gitleaks":
                    sev = "high"  # a live-looking secret in source is always serious
                else:
                    sev = {"error": "high", "warning": "medium", "note": "low"}.get(level, "medium")
            loc = (res.get("locations") or [{}])[0].get("physicalLocation", {})
            path_ = clean_path(loc.get("artifactLocation", {}).get("uri", ""), workspace)
            line = (loc.get("region") or {}).get("startLine", "")
            rule_id = res.get("ruleId") or rule.get("id") or ""
            msg = ((res.get("message") or {}).get("text") or "").strip()
            short = ((rule.get("shortDescription") or {}).get("text") or "").strip()
            # Semgrep's shortDescription is just "Semgrep Finding: <rule id>"; its message says what is wrong
            title = msg if (tool == "Semgrep" or not short) else short
            if tool == "Semgrep" and ". " in title[:200]:
                title = title.split(". ")[0] + "."
            cwe = ", ".join(
                sorted({t.split("/")[-1].split(":")[0].upper() for t in props.get("tags", []) if "cwe" in t.lower()}),
            )
            findings.append({
                "type": "SAST",
                "tool": tool,
                "severity": sev,
                "rule": rule_id.split(".")[-1] if tool == "Semgrep" else rule_id,
                "title": title.splitlines()[0][:200] if title else rule_id,
                "location": f"{path_}:{line}" if line else path_,
                "cwe": cwe,
                "package": "",
                "version": "",
                "fixed_in": "",
                "detail": ((res.get("message") or {}).get("text") or "").strip()[:500],
            })
    return findings


# OSV-Scanner JSON (SCA)
def fixed_versions(vuln, pkg_name):
    fixed = set()
    for aff in vuln.get("affected", []) or []:
        if (aff.get("package") or {}).get("name") not in (None, pkg_name):
            continue
        for rng in aff.get("ranges", []) or []:
            for ev in rng.get("events", []) or []:
                if "fixed" in ev:
                    fixed.add(ev["fixed"])
    return ", ".join(sorted(fixed))


def parse_osv(path, workspace):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    findings = []
    for result in data.get("results", []) or []:
        source = clean_path((result.get("source") or {}).get("path", ""), workspace)
        for p in result.get("packages", []) or []:
            pkg = p.get("package", {})
            vulns = {v["id"]: v for v in p.get("vulnerabilities", []) or []}
            # one finding per group (aliases of the same issue are grouped by OSV-Scanner)
            for g in p.get("groups", []) or [{"ids": list(vulns)}]:
                ids = g.get("ids") or []
                v = next((vulns[i] for i in ids if i in vulns), None)
                if v is None:
                    continue
                sev = cvss_band(g.get("max_severity"))
                if sev is None:
                    sev = ((v.get("database_specific") or {}).get("severity") or "medium").lower()
                    sev = {"moderate": "medium"}.get(sev, sev)
                    if sev not in SEVERITIES:
                        sev = "medium"
                aliases = sorted(set(g.get("aliases") or []) | set(ids))
                cve = next((a for a in aliases if a.startswith("CVE-")), aliases[0] if aliases else v["id"])
                findings.append({
                    "type": "SCA",
                    "tool": "OSV-Scanner",
                    "severity": sev,
                    "rule": cve,
                    "title": (v.get("summary") or v.get("id"))[:200],
                    "location": source,
                    "cwe": ", ".join((v.get("database_specific") or {}).get("cwe_ids") or []),
                    "package": pkg.get("name", ""),
                    "version": pkg.get("version", ""),
                    "fixed_in": fixed_versions(v, pkg.get("name")),
                    "detail": ", ".join(aliases),
                })
    return findings


# rendering
def sev_rank(f):
    return (SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 99, f["tool"], f["location"])


def counts_table(findings):
    by = defaultdict(Counter)
    for f in findings:
        by[(f["type"], f["tool"])][f["severity"]] += 1
    rows = []
    for typ, tool in sorted(by):
        c = by[(typ, tool)]
        rows.append([typ, tool] + [c.get(s, 0) for s in SEVERITIES] + [sum(c.values())])
    tot = Counter(f["severity"] for f in findings)
    rows.append(["**Total**", ""] + [tot.get(s, 0) for s in SEVERITIES] + [len(findings)])
    return rows


SECTIONS = [  # (key, heading, predicate)
    ("code", "SAST: code findings", lambda f: f["type"] == "SAST" and f["tool"] != "Gitleaks"),
    ("secrets", "SAST: hard-coded secrets", lambda f: f["tool"] == "Gitleaks"),
    ("sca", "SCA: vulnerable dependencies", lambda f: f["type"] == "SCA"),
]


def md_escape(s):
    return str(s).replace("|", "\\|").replace("\n", " ")


def render_md(findings, args, tools_run, limit=None):
    gen = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    out = [
        f"# {args.title}",
        "",
        f"{args.context}  ",
        f"Generated {gen}" + (f" · [workflow run]({args.run_url})" if args.run_url else ""),
        "",
    ]
    out += [
        "## Totals",
        "",
        "| Scan | Tool | Critical | High | Medium | Low | Info | Total |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for r in counts_table(findings):
        out.append("| " + " | ".join(str(x) for x in r) + " |")
    out += ["", "Tools run: " + ", ".join(tools_run) if tools_run else "No scanner results found."]
    for key, heading, pred in SECTIONS:
        items = sorted((f for f in findings if pred(f)), key=sev_rank)
        out += ["", f"## {heading} ({len(items)})", ""]
        if not items:
            out.append("None.")
            continue
        shown = items if limit is None else items[:limit]
        if key == "code":
            out += ["| Severity | Tool | Rule | Finding | Location |", "|---|---|---|---|---|"]
            for f in shown:
                out.append(
                    f"| {f['severity']} | {f['tool']} | {md_escape(f['rule'])} | {md_escape(f['title'])} "
                    f"| `{md_escape(f['location'])}` |",
                )
        elif key == "secrets":
            out += ["| Severity | Secret type | Location |", "|---|---|---|"]
            for f in shown:
                out.append(f"| {f['severity']} | {md_escape(f['rule'])} | `{md_escape(f['location'])}` |")
        else:
            out += [
                "| Severity | Package | Version | Vulnerability | Fixed in | Lockfile |",
                "|---|---|---|---|---|---|",
            ]
            for f in shown:
                out.append(
                    f"| {f['severity']} | {md_escape(f['package'])} | {f['version']} "
                    f"| {md_escape(f['rule'])}: {md_escape(f['title'])} "
                    f"| {md_escape(f['fixed_in'] or '-')} | `{md_escape(f['location'])}` |",
                )
        if limit is not None and len(items) > limit:
            out.append(
                f"\n_Showing the {limit} most severe of {len(items)}. The full list is in the **appsec-report** artifact (report.html, "
                f"findings.csv)._",
            )
    return "\n".join(out) + "\n"


HTML_STYLE = """
/* Soft slate page with off-white panels instead of bright white. All text and badge colors pass
   WCAG AA contrast (4.5:1 or more) on the backgrounds they sit on. Printing switches back to white.
   Sizes are relative (rem/em/%) and scale with the window: clamp() sets a min, preferred and max.
   Below 48rem wide (phones, narrow windows) each table row turns into a labelled card. */
:root{--page:#E8EDF2;--panel:#F5F7FA;--head:#DAE2EA;--line:#C3CDD8;--text:#1F2328;--muted:#4F5A66;--link:#0550AE;
  --gap:clamp(.5rem,1.5vw,1rem);--pad:clamp(.75rem,3vw,2rem)}
*{box-sizing:border-box}
html{font-size:100%;-webkit-text-size-adjust:100%}
body{font-family:-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;margin:0;padding:var(--pad);
  color:var(--text);background:var(--page);font-size:clamp(.875rem,.82rem + .25vw,1rem);line-height:1.45}
.wrap{width:100%;max-width:90rem;margin:0 auto}
a{color:var(--link)}
h1{font-size:clamp(1.25rem,1rem + 1.2vw,1.75rem);margin:0 0 .25em;overflow-wrap:anywhere}
h2{font-size:clamp(1.05rem,.95rem + .6vw,1.3rem);margin:2em 0 .5em;
  border-bottom:1px solid var(--line);padding-bottom:.25em}
.meta{color:var(--muted);font-size:.85em;margin-bottom:1.25em}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(min(100%,7.5rem),1fr));gap:var(--gap);margin:1em 0}
.card{background:var(--panel);border:1px solid var(--line);border-radius:.4rem;padding:.6em 1em}
.card .n{font-size:clamp(1.4rem,1.1rem + 1.2vw,2rem);font-weight:600;line-height:1.2}
.card .l{font-size:.75em;color:var(--muted);text-transform:uppercase}
.tbl{width:100%;overflow-x:auto}
table{border-collapse:collapse;width:100%;font-size:.85em;background:var(--panel)}
th,td{border:1px solid var(--line);padding:.45em .6em;text-align:left;vertical-align:top}
th{background:var(--head)} td.num{text-align:right;font-variant-numeric:tabular-nums}
td:first-child,td.nw{white-space:nowrap}
code{font-size:.92em;overflow-wrap:anywhere}
.sev{display:inline-block;padding:.1em .6em;border-radius:1em;font-size:.85em;font-weight:600;
  color:#fff;white-space:nowrap}
.critical{background:#82071e}.high{background:#cf222e}.medium{background:#8a5a00}.low{background:#0969da}.info{background:#57606a}
@media (max-width:48rem){
  table,tbody,tr,td{display:block;width:100%} thead{display:none}
  table{background:none;border:0}
  tr{background:var(--panel);border:1px solid var(--line);border-radius:.4rem;margin:0 0 var(--gap);padding:.25em 0}
  td{border:0;padding:.3em .75em;display:grid;grid-template-columns:minmax(6.5rem,35%) 1fr;gap:.75em;
    text-align:left;white-space:normal}
  td::before{content:attr(data-label);font-weight:600;color:var(--muted)}
  td.num{text-align:left} td>.sev{justify-self:start}
}
@media print{body{padding:12mm;background:#fff;font-size:10pt} table,.card,tr{background:#fff} th{background:#f0f3f6}
  .tbl{overflow:visible} h2{page-break-after:avoid} tr{page-break-inside:avoid}}
"""


def html_table(headers, rows, num_from=None, nowrap=()):
    """rows: lists of cell HTML (already escaped). Every cell gets its column name as data-label, which the narrow-screen layout shows next to
    the value."""
    e = html.escape
    out = [
        "<div class='tbl'><table><thead><tr>"
        + "".join(f"<th scope='col'>{e(h)}</th>" for h in headers)
        + "</tr></thead><tbody>",
    ]
    for r in rows:
        cells = []
        for i, (h, c) in enumerate(zip(headers, r)):
            cls = " class='num'" if num_from is not None and i >= num_from else (" class='nw'" if h in nowrap else "")
            cells.append(f"<td{cls} data-label='{e(h)}'>{c}</td>")
        out.append("<tr>" + "".join(cells) + "</tr>")
    out.append("</tbody></table></div>")
    return "\n".join(out)


def render_html(findings, args, tools_run):
    e = html.escape
    gen = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    tot = Counter(f["severity"] for f in findings)

    def badge(sev):
        return f"<span class='sev {sev}'>{sev}</span>"

    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>"
        "<meta name='viewport' content='width=device-width, initial-scale=1'>"
        f"<title>{e(args.title)}</title><style>{HTML_STYLE}</style></head><body><div class='wrap'>",
        f"<h1>{e(args.title)}</h1><div class='meta'>{e(args.context)}<br>Generated {gen}"
        + (f" · <a href='{e(args.run_url)}'>workflow run</a>" if args.run_url else "")
        + "</div>",
        "<div class='cards'>",
    ]
    for s in SEVERITIES:
        parts.append(f"<div class='card'><div class='n'>{tot.get(s, 0)}</div><div class='l'>{badge(s)}</div></div>")
    parts.append(f"<div class='card'><div class='n'>{len(findings)}</div><div class='l'>total</div></div></div>")

    parts.append("<h2>Totals by tool</h2>")
    rows = [[e(str(x).replace("**", "")) for x in r] for r in counts_table(findings)]
    parts.append(html_table(["Scan", "Tool"] + [s.title() for s in SEVERITIES] + ["Total"], rows, num_from=2))
    parts.append("<p class='meta'>Tools run: " + e(", ".join(tools_run) or "none") + "</p>")

    for key, heading, pred in SECTIONS:
        items = sorted((f for f in findings if pred(f)), key=sev_rank)[:HTML_ROWS_PER_TYPE]
        parts.append(f"<h2>{heading} ({len(items)})</h2>")
        if not items:
            parts.append("<p>None.</p>")
            continue
        if key == "code":
            parts.append(
                html_table(
                    ["Severity", "Tool", "Rule", "Finding", "CWE", "Location"],
                    [
                        [
                            badge(f["severity"]),
                            e(f["tool"]),
                            e(f["rule"]),
                            e(f["title"]),
                            e(f["cwe"]),
                            f"<code>{e(f['location'])}</code>",
                        ]
                        for f in items
                    ],
                    nowrap=("CWE",),
                ),
            )
        elif key == "secrets":
            parts.append(
                html_table(
                    ["Severity", "Secret type", "Description", "Location"],
                    [
                        [badge(f["severity"]), e(f["rule"]), e(f["title"]), f"<code>{e(f['location'])}</code>"]
                        for f in items
                    ],
                ),
            )
        else:
            parts.append(
                html_table(
                    ["Severity", "Package", "Version", "Vulnerability", "Summary", "Fixed in", "Lockfile"],
                    [
                        [
                            badge(f["severity"]),
                            e(f["package"]),
                            e(f["version"]),
                            e(f["rule"]),
                            e(f["title"]),
                            e(f["fixed_in"] or "-"),
                            f"<code>{e(f['location'])}</code>",
                        ]
                        for f in items
                    ],
                    nowrap=("Version", "Fixed in"),
                ),
            )
    parts.append("</div></body></html>")
    return "\n".join(parts)


# Output formats: --formats key -> file name
FORMATS = {"html": "report.html", "md": "report.md", "csv": "findings.csv", "json": "findings.json"}


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", required=True, help="folder with *.sarif and osv-scanner.json")
    ap.add_argument("--out", default="appsec-report")
    ap.add_argument(
        "--workspace", default=os.environ.get("GITHUB_WORKSPACE", ""), help="path prefix to strip from file paths",
    )
    ap.add_argument("--title", default="AppSec scan report")
    ap.add_argument("--context", default="")
    ap.add_argument("--run-url", default="")
    ap.add_argument("--summary", help="file to append the short Markdown report to (e.g. $GITHUB_STEP_SUMMARY)")
    ap.add_argument(
        "--formats",
        default=",".join(FORMATS),
        help="comma-separated: " + ", ".join(f"{k} ({v})" for k, v in FORMATS.items()) + "; default all",
    )
    args = ap.parse_args()
    formats = [f.strip().lower() for f in args.formats.split(",") if f.strip()]
    bad = [f for f in formats if f not in FORMATS]
    if bad or not formats:
        ap.error(f"unknown format(s) {', '.join(bad) or '(none)'}; choose from {', '.join(FORMATS)}")

    findings, tools_run = [], []
    for path in sorted(glob.glob(os.path.join(args.results, "**", "*.sarif"), recursive=True)):
        items = parse_sarif(path, args.workspace)
        findings += items
        with open(path, encoding="utf-8") as fh:
            for run in json.load(fh).get("runs", []):
                name = run.get("tool", {}).get("driver", {}).get("name", "?")
                tools_run.append(
                    "Semgrep"
                    if name.lower().startswith("semgrep")
                    else ("Gitleaks" if name.lower() == "gitleaks" else name),
                )
    for path in sorted(glob.glob(os.path.join(args.results, "**", "osv-scanner.json"), recursive=True)):
        findings += parse_osv(path, args.workspace)
        tools_run.append("OSV-Scanner")
    tools_run = sorted(set(tools_run))

    os.makedirs(args.out, exist_ok=True)
    if "md" in formats:
        with open(os.path.join(args.out, FORMATS["md"]), "w", encoding="utf-8") as fh:
            fh.write(render_md(findings, args, tools_run))
    if "html" in formats:
        with open(os.path.join(args.out, FORMATS["html"]), "w", encoding="utf-8") as fh:
            fh.write(render_html(findings, args, tools_run))
    if "csv" in formats:
        cols = [
            "type",
            "tool",
            "severity",
            "rule",
            "title",
            "location",
            "cwe",
            "package",
            "version",
            "fixed_in",
            "detail",
        ]
        with open(os.path.join(args.out, FORMATS["csv"]), "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            w.writerows(sorted(findings, key=sev_rank))
    if "json" in formats:
        with open(os.path.join(args.out, FORMATS["json"]), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "title": args.title,
                    "context": args.context,
                    "tools": tools_run,
                    "totals": Counter(f["severity"] for f in findings),
                    "findings": sorted(findings, key=sev_rank),
                },
                fh,
                indent=2,
            )
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(render_md(findings, args, tools_run, limit=SUMMARY_ROWS))
            fh.write(
                "\n**Download the full report:** this run's **appsec-report** artifact (report.html, report.md, findings.csv, findings.json, "
                "raw scanner output).\n",
            )

    tot = Counter(f["severity"] for f in findings)
    print(f"{len(findings)} findings from {', '.join(tools_run) or 'no tools'}: " + ", ".join(f"{s} {tot.get(s, 0)}" for s in SEVERITIES))
    print(f"Report written to {args.out}/ ({', '.join(FORMATS[f] for f in formats)})")


if __name__ == "__main__":
    main()
