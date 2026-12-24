"""Offline security log analyzer for authorized and synthetic log files."""
from __future__ import annotations
import argparse
import json
import re
from collections import defaultdict
from datetime import datetime
from html import escape
from pathlib import Path

FAILED_RE = re.compile(
    r"^(?P<ts>\S+)\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"(?P<event>LOGIN_FAILED|LOGIN_SUCCESS|SUDO|ACCESS_DENIED)\s+user=(?P<user>[\w.-]+)(?:\s+detail=(?P<detail>.*))?$"
)

def parse_line(line: str):
    match = FAILED_RE.match(line.strip())
    if not match:
        return None
    data = match.groupdict()
    try:
        datetime.fromisoformat(data["ts"].replace("Z", "+00:00"))
    except ValueError:
        return None
    return data

def analyze_lines(lines, threshold=5, window_minutes=10):
    """Return parsed events, findings and a small summary.

    The input format is intentionally simple and intended for synthetic lab data.
    Threshold is a count of failed logins from one source IP in the supplied file.
    """
    events, invalid = [], 0
    for line in lines:
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        event = parse_line(line)
        if event is None:
            invalid += 1
        else:
            events.append(event)

    failures_by_ip = defaultdict(list)
    for event in events:
        if event["event"] == "LOGIN_FAILED":
            failures_by_ip[event["ip"]].append(event)

    findings = []
    for ip, failures in failures_by_ip.items():
        if len(failures) >= threshold:
            findings.append({
                "rule": "AUTH-001",
                "severity": "HIGH",
                "title": "Repeated failed login attempts",
                "source_ip": ip,
                "count": len(failures),
                "recommendation": "Verify whether the activity is expected; review account exposure, MFA, rate limiting and authentication controls."
            })

    for event in events:
        if event["event"] == "SUDO":
            findings.append({
                "rule": "PRIV-001",
                "severity": "MEDIUM",
                "title": "Privileged command activity observed",
                "source_ip": event["ip"],
                "count": 1,
                "recommendation": "Confirm the user and action were authorized; review endpoint audit records and least-privilege assignments."
            })

    success_by_ip = defaultdict(list)
    for event in events:
        if event["event"] == "LOGIN_SUCCESS":
            success_by_ip[event["ip"]].append(event)
    for ip, successes in success_by_ip.items():
        if failures_by_ip.get(ip):
            findings.append({
                "rule": "AUTH-002",
                "severity": "MEDIUM",
                "title": "Successful login after failed attempts",
                "source_ip": ip,
                "count": len(successes),
                "recommendation": "Correlate timestamps, account context and MFA results; determine whether the sequence is benign or suspicious."
            })

    counts = defaultdict(int)
    for event in events:
        counts[event["event"]] += 1

    return {
        "summary": {
            "total_events": len(events),
            "invalid_lines": invalid,
            "failed_logins": counts["LOGIN_FAILED"],
            "successful_logins": counts["LOGIN_SUCCESS"],
            "privileged_events": counts["SUDO"],
            "findings": len(findings),
        },
        "events": events,
        "findings": findings,
        "disclaimer": "Rule-based indicators are investigation leads, not proof of compromise."
    }

def render_html(report):
    summary = report["summary"]
    rows = "".join(
        "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>".format(
            escape(f["severity"]), escape(f["rule"]), escape(f["title"]),
            escape(f["source_ip"]), escape(f["recommendation"])
        ) for f in report["findings"]
    )
    if not rows:
        rows = '<tr><td colspan="5">No rule matches. This does not prove the system is secure.</td></tr>'
    cards = "".join(
        f'<div class="card"><span>{escape(k.replace("_", " ").title())}</span><strong>{v}</strong></div>'
        for k, v in summary.items()
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SentinelLog Security Report</title>
<style>
body{{font-family:Arial,sans-serif;background:#f4f6fa;color:#182230;margin:0;padding:32px}}
main{{max-width:1100px;margin:auto}}h1{{margin-bottom:6px}}.muted{{color:#586579}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(145px,1fr));gap:12px;margin:24px 0}}
.card{{background:white;padding:18px;border-radius:12px;box-shadow:0 2px 8px #14213d12}}
.card span{{display:block;color:#667085;font-size:13px}}.card strong{{font-size:28px;display:block;margin-top:8px}}
table{{width:100%;border-collapse:collapse;background:white;border-radius:12px;overflow:hidden}}
th,td{{padding:13px;text-align:left;border-bottom:1px solid #e7eaf0;vertical-align:top}}th{{background:#e9eef7}}
.note{{background:#fff7e6;padding:14px;border-radius:10px;margin:18px 0}}
</style></head><body><main>
<h1>SentinelLog</h1><p class="muted">Offline security log analysis report</p>
<div class="cards">{cards}</div>
<h2>Findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Finding</th><th>Source IP</th><th>Recommendation</th></tr></thead>
<tbody>{rows}</tbody></table>
<p class="note">{escape(report["disclaimer"])} Validate alerts with additional authorized evidence.</p>
<p class="muted">Generated locally. Review data handling and redact sensitive information before sharing.</p>
</main></body></html>"""

def main():
    parser = argparse.ArgumentParser(description="Analyze a simple authorized authentication log.")
    parser.add_argument("logfile", help="Path to UTF-8 log file")
    parser.add_argument("--threshold", type=int, default=5, help="Failed logins from one IP that trigger AUTH-001")
    parser.add_argument("--out", default="sentinellog-report", help="Output filename prefix")
    args = parser.parse_args()
    if args.threshold < 1:
        parser.error("--threshold must be at least 1")
    lines = Path(args.logfile).read_text(encoding="utf-8").splitlines()
    report = analyze_lines(lines, threshold=args.threshold)
    Path(args.out + ".json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    Path(args.out + ".html").write_text(render_html(report), encoding="utf-8")
    print(json.dumps(report["summary"], indent=2))
    print(f"Created {args.out}.json and {args.out}.html")

if __name__ == "__main__":
    main()
