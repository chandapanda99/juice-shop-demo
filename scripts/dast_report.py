#!/usr/bin/env python3
"""
Turn the raw output of the DAST scan (OWASP ZAP) into a shareable report, separate from the
SAST + SCA report but in the same style (it reuses appsec_report.py's page styling).

Reads every ZAP JSON report (zap-*.json, from ZAP's -J option) in --results.

Writes to --out:
  report.html    self-contained, styled; open in a browser or print to PDF
  report.md      the same report as Markdown
  findings.csv   one row per alert type (opens in Excel)
  findings.json  machine-readable
and, with --summary, appends a shorter Markdown version to the GitHub Actions job summary.

Standard library only.  Usage:
  python3 scripts/dast_report.py --results zap --out dast-report [--summary "$GITHUB_STEP_SUMMARY"]
"""

import argparse
import csv
import datetime as dt
import glob
import html
import json
import os
import re
from collections import Counter

from appsec_report import FORMATS, HTML_STYLE, SEVERITIES, html_table, md_escape

SUMMARY_ROWS = 25  # alert types shown in the job summary
EXAMPLE_URLS = 3  # example URLs listed per alert type
RISK = {"3": "high", "2": "medium", "1": "low", "0": "info"}  # ZAP riskcode -> severity
CONFIDENCE = {"4": "Confirmed", "3": "High", "2": "Medium", "1": "Low", "0": "False positive"}


def text(s):
    """ZAP's descriptions are small HTML fragments (<p>...</p>); turn them into plain text."""
    s = re.sub(r"</p>\s*<p>", "\n", s or "")
    return html.unescape(re.sub(r"<[^>]+>", "", s)).strip()


def parse_zap(path):
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    findings = []
    for site in data.get("site", []) or []:
        target = site.get("@name", "")
        for a in site.get("alerts", []) or []:
            instances = a.get("instances", []) or []
            urls = []
            for i in instances:
                u = f"{i.get('method', '')} {i.get('uri', '')}".strip()
                if u and u not in urls:
                    urls.append(u)
            cwe = a.get("cweid", "")
            findings.append({
                "type": "DAST",
                "tool": "ZAP",
                "severity": RISK.get(str(a.get("riskcode")), "info"),
                "rule": str(a.get("pluginid", "")),
                "title": a.get("name") or a.get("alert") or "",
                "confidence": CONFIDENCE.get(str(a.get("confidence")), ""),
                "cwe": f"CWE-{cwe}" if cwe and cwe not in ("-1", "0") else "",
                "instances": int(a.get("count") or len(instances) or 0),
                "target": target,
                "urls": urls[:EXAMPLE_URLS],
                "description": text(a.get("desc"))[:1000],
                "solution": text(a.get("solution"))[:1000],
                "reference": text(a.get("reference")).split("\n")[0] if a.get("reference") else "",
            })
    return findings, data.get("@version", "")


def sev_rank(f):
    return (SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else 99, -f["instances"], f["title"])


def render_md(findings, args, meta, limit=None):
    gen = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    tot = Counter(f["severity"] for f in findings)
    out = [
        f"# {args.title}",
        "",
        *([f"{args.context}  "] if args.context else []),
        f"Generated {gen}" + (f" · [workflow run]({args.run_url})" if args.run_url else ""),
        "",
        "## Totals",
        "",
        "| Scan | Tool | " + " | ".join(s.title() for s in SEVERITIES) + " | Total |",
        "|---|---|" + "---|" * (len(SEVERITIES) + 1),
        f"| DAST | {meta['tool']} | " + " | ".join(str(tot.get(s, 0)) for s in SEVERITIES) + f" | {len(findings)} |",
        "",
        f"Target: {', '.join(meta['targets']) or 'unknown'} · Scan: {meta['scan']}",
    ]
    items = sorted(findings, key=sev_rank)
    out += ["", f"## DAST: alerts by type ({len(items)})", ""]
    if not items:
        out.append("None.")
    else:
        shown = items if limit is None else items[:limit]
        out += ["| Severity | Alert | CWE | Confidence | Instances | Example URL |", "|---|---|---|---|---|---|"]
        for f in shown:
            out.append(
                f"| {f['severity']} | {md_escape(f['title'])} | {f['cwe'] or '-'} | {f['confidence']} "
                f"| {f['instances']} | `{md_escape(f['urls'][0] if f['urls'] else f['target'])}` |",
            )
        if limit is not None and len(items) > limit:
            out.append(f"\n_Showing the {limit} most severe of {len(items)}._")
        if limit is None:
            out += ["", "## How to fix", ""]
            for f in items:
                if f["severity"] == "info":
                    continue
                out += [f"### {f['severity'].title()}: {f['title']}", "", f["solution"] or "-", ""]
                if f["reference"]:
                    out += [f"Reference: {f['reference']}", ""]
    return "\n".join(out) + "\n"


def render_html(findings, args, meta):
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
    parts.append(f"<div class='card'><div class='n'>{len(findings)}</div><div class='l'>alert types</div></div></div>")

    parts.append("<h2>Totals by tool</h2>")
    row = ["DAST", e(meta["tool"])] + [str(tot.get(s, 0)) for s in SEVERITIES] + [str(len(findings))]
    parts.append(html_table(["Scan", "Tool"] + [s.title() for s in SEVERITIES] + ["Total"], [row], num_from=2))
    targets = e(", ".join(meta["targets"]) or "unknown")
    parts.append(f"<p class='meta'>Target: {targets} · Scan: {e(meta['scan'])}</p>")

    items = sorted(findings, key=sev_rank)
    parts.append(f"<h2>DAST: alerts by type ({len(items)})</h2>")
    if not items:
        parts.append("<p>None.</p>")
    else:
        rows = []
        for f in items:
            urls = "<br>".join(f"<code>{e(u)}</code>" for u in f["urls"]) or f"<code>{e(f['target'])}</code>"
            rows.append([
                badge(f["severity"]),
                e(f["title"]),
                e(f["cwe"] or "-"),
                e(f["confidence"]),
                str(f["instances"]),
                urls,
                e(f["solution"][:300] + ("..." if len(f["solution"]) > 300 else "")),
            ])
        parts.append(
            html_table(
                ["Severity", "Alert", "CWE", "Confidence", "Instances", "Example URLs", "How to fix"],
                rows,
                nowrap=("CWE",),
            ),
        )
    parts.append("</div></body></html>")
    return "\n".join(parts)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--results", required=True, help="folder with ZAP's JSON report(s), zap-*.json")
    ap.add_argument("--out", default="dast-report")
    ap.add_argument("--title", default="DAST scan report")
    ap.add_argument("--context", default="")
    ap.add_argument("--scan", default="", help="scan type shown in the report, e.g. 'baseline (passive)'")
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

    findings, versions, scans = [], set(), []
    for path in sorted(glob.glob(os.path.join(args.results, "**", "zap*.json"), recursive=True)):
        items, version = parse_zap(path)
        findings += items
        versions.add(version)
        m = re.match(r"zap-(\w+)\.json$", os.path.basename(path))
        if m:
            scans.append(m.group(1))
    meta = {
        "tool": "ZAP " + ", ".join(sorted(v for v in versions if v)) if versions else "ZAP",
        "targets": sorted({f["target"] for f in findings}),
        "scan": args.scan or ", ".join(scans) or "unknown",
    }
    if not versions:
        print(f"No ZAP results (zap-*.json) found in {args.results}")

    os.makedirs(args.out, exist_ok=True)
    if "md" in formats:
        with open(os.path.join(args.out, FORMATS["md"]), "w", encoding="utf-8") as fh:
            fh.write(render_md(findings, args, meta))
    if "html" in formats:
        with open(os.path.join(args.out, FORMATS["html"]), "w", encoding="utf-8") as fh:
            fh.write(render_html(findings, args, meta))
    if "csv" in formats:
        cols = ["type", "tool", "severity", "rule", "title", "confidence", "cwe", "instances", "target", "urls",
                "description", "solution", "reference"]
        with open(os.path.join(args.out, FORMATS["csv"]), "w", newline="", encoding="utf-8") as fh:
            w = csv.DictWriter(fh, fieldnames=cols)
            w.writeheader()
            for f in sorted(findings, key=sev_rank):
                w.writerow({**f, "urls": " ; ".join(f["urls"])})
    if "json" in formats:
        with open(os.path.join(args.out, FORMATS["json"]), "w", encoding="utf-8") as fh:
            json.dump(
                {
                    "title": args.title,
                    "context": args.context,
                    "tool": meta["tool"],
                    "targets": meta["targets"],
                    "scan": meta["scan"],
                    "totals": Counter(f["severity"] for f in findings),
                    "findings": sorted(findings, key=sev_rank),
                },
                fh,
                indent=2,
            )
    if args.summary:
        with open(args.summary, "a", encoding="utf-8") as fh:
            fh.write(render_md(findings, args, meta, limit=SUMMARY_ROWS))
            fh.write(
                "\n**Download the full report:** this run's **appsec-dast-report** artifact (report.html, report.md, "
                "findings.csv, findings.json, ZAP's own reports).\n",
            )

    tot = Counter(f["severity"] for f in findings)
    print(f"{len(findings)} alert types from {meta['tool']}: " + ", ".join(f"{s} {tot.get(s, 0)}" for s in SEVERITIES))
    print(f"Report written to {args.out}/ ({', '.join(FORMATS[f] for f in formats)})")


if __name__ == "__main__":
    main()
