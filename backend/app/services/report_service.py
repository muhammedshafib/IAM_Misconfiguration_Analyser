
import csv
import html
import io
import json


def get_report_data(scan):
    """Build a report from a saved scan."""

    result = scan.result_data or {}

    return {
        "scan_id": scan.scan_id,
        "account": scan.profile_name,
        "status": scan.status,
        "started_at": (
            scan.started_at.isoformat()
            if scan.started_at else None
        ),
        "completed_at": (
            scan.completed_at.isoformat()
            if scan.completed_at else None
        ),
        "risk_summary": result.get(
            "risk_summary",
            scan.risk_summary or {},
        ),
        "summary": result.get(
            "summary",
            scan.summary or {},
        ),
        "findings": result.get("findings", []),
        "attack_paths": result.get("attack_paths", []),
    }


def generate_json_report(scan):
    """Generate a JSON security report."""

    report = get_report_data(scan)

    return json.dumps(
        report,
        indent=4,
        default=str,
    )


def safe_csv_value(value):
    """Reduce spreadsheet formula injection risk."""

    if value is None:
        return ""

    if isinstance(value, (dict, list)):
        value = json.dumps(value, default=str)

    value = str(value)

    # Spreadsheet applications may interpret these
    # leading characters as formulas.
    if value.lstrip().startswith(
        ("=", "+", "-", "@", "\t", "\r")
    ):
        value = "'" + value

    return value


def generate_csv_report(scan):
    """Generate a CSV report containing all findings."""

    report = get_report_data(scan)

    output = io.StringIO(newline="")

    writer = csv.writer(output)

    writer.writerow([
        "Scan ID",
        "AWS Account",
        "Risk Level",
        "Risk Score",
        "Finding ID",
        "Check ID",
        "Finding Title",
        "Resource Name",
        "Resource Type",
        "Resource ARN",
        "Severity",
        "Status",
        "Risk Points",
        "Description",
        "Evidence",
        "Recommendation",
        "MITRE ATT&CK",
    ])

    risk = report["risk_summary"]

    findings = report["findings"]

    if not findings:
        writer.writerow([
            report["scan_id"],
            report["account"],
            risk.get("risk_level", ""),
            risk.get("risk_score", 0),
            "",
            "",
            "No findings detected",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
            "",
        ])

    for finding in findings:
        mitre = finding.get("mitre_attack") or {}
        mitre_label = (
            f"{mitre.get('id')} {mitre.get('name')}".strip()
            if mitre else ""
        )

        writer.writerow([
            safe_csv_value(report["scan_id"]),
            safe_csv_value(report["account"]),
            safe_csv_value(risk.get("risk_level")),
            safe_csv_value(risk.get("risk_score")),
            safe_csv_value(finding.get("finding_id")),
            safe_csv_value(finding.get("check_id")),
            safe_csv_value(finding.get("title")),
            safe_csv_value(finding.get("resource_name")),
            safe_csv_value(finding.get("resource_type")),
            safe_csv_value(finding.get("resource_arn")),
            safe_csv_value(finding.get("severity")),
            safe_csv_value(finding.get("status")),
            safe_csv_value(finding.get("risk_points")),
            safe_csv_value(finding.get("description")),
            safe_csv_value(finding.get("evidence")),
            safe_csv_value(finding.get("recommendation")),
            safe_csv_value(mitre_label),
        ])

    return output.getvalue()


def generate_html_report(scan):
    """Generate a standalone HTML security report."""

    report = get_report_data(scan)

    risk = report["risk_summary"]
    findings = report["findings"]
    attack_paths = report["attack_paths"]

    rows = []

    for finding in findings:
        mitre = finding.get("mitre_attack") or {}
        mitre_cell = (
            f"{html.escape(str(mitre.get('id')))} &middot; {html.escape(str(mitre.get('name')))}"
            if mitre else "&mdash;"
        )
        rows.append(
            "<tr>"
            f"<td>{html.escape(str(finding.get('title') or ''))}</td>"
            f"<td>{html.escape(str(finding.get('resource_name') or ''))}</td>"
            f"<td>{html.escape(str(finding.get('severity') or ''))}</td>"
            f"<td>{html.escape(str(finding.get('status') or ''))}</td>"
            f"<td>{html.escape(str(finding.get('risk_points') or 0))}</td>"
            f"<td>{mitre_cell}</td>"
            f"<td>{html.escape(str(finding.get('recommendation') or ''))}</td>"
            "</tr>"
        )

    if not rows:
        rows.append(
            '<tr><td colspan="7">No findings detected</td></tr>'
        )

    narrative_blocks = []

    for index, path in enumerate(attack_paths, start=1):
        step_lines = []
        for step in path.get("steps", []):
            step_lines.append(
                "<li>"
                f"<code>{html.escape(str(step.get('from') or ''))}</code>"
                " &rarr; "
                f"<code>{html.escape(str(step.get('to') or ''))}</code>"
                f"<br><span class='technique'>{html.escape(str(step.get('technique') or ''))}"
                f" (MITRE {html.escape(str(step.get('mitre_id') or ''))})</span>"
                "</li>"
            )

        narrative_blocks.append(
            "<div class='attack-path'>"
            f"<h3>Attack Path {index} &mdash; {len(path.get('steps', []))} step(s)</h3>"
            f"<ol>{''.join(step_lines)}</ol>"
            "</div>"
        )

    if not narrative_blocks:
        narrative_blocks.append(
            "<p>No privilege-escalation chain to Administrator-equivalent "
            "access was found in the currently collected data.</p>"
        )

    account = html.escape(str(report["account"]))
    scan_id = html.escape(str(report["scan_id"]))
    risk_level = html.escape(str(risk.get("risk_level", "unknown")))
    risk_score = html.escape(str(risk.get("risk_score", 0)))
    total_findings = html.escape(
        str(risk.get("total_findings", len(findings)))
    )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>AWS IAM Security Report</title>
<style>
body {{
    font-family: Arial, sans-serif;
    margin: 35px;
    color: #202b3c;
    background: #f5f7fb;
}}
header, .summary, .report-table {{
    background: white;
    padding: 22px;
    border-radius: 10px;
    margin-bottom: 20px;
}}
h1 {{ color: #153b60; }}
.summary-grid {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 15px;
}}
.metric {{
    padding: 15px;
    background: #edf4fa;
    border-radius: 8px;
}}
.metric strong {{
    display: block;
    font-size: 22px;
    margin-top: 8px;
}}
table {{
    width: 100%;
    border-collapse: collapse;
    background: white;
}}
th, td {{
    border-bottom: 1px solid #dce3eb;
    padding: 12px;
    text-align: left;
    vertical-align: top;
    font-size: 13px;
    overflow-wrap: anywhere;
}}
th {{
    background: #eaf0f6;
}}
.attack-path {{
    border-left: 4px solid #c0392b;
    background: #fdf2f1;
    padding: 12px 16px;
    margin-bottom: 14px;
    border-radius: 0 8px 8px 0;
}}
.attack-path h3 {{
    margin: 0 0 8px 0;
    color: #8e1b1b;
    font-size: 15px;
}}
.attack-path ol {{ margin: 0; padding-left: 18px; }}
.attack-path li {{ margin-bottom: 8px; font-size: 13px; }}
.attack-path code {{
    background: #fff;
    border: 1px solid #e3c9c7;
    padding: 1px 5px;
    border-radius: 4px;
    font-size: 11px;
}}
.technique {{ color: #8e1b1b; font-size: 11.5px; }}
.notice {{
    background: #eef6ee;
    border-left: 4px solid #2e7d32;
    padding: 10px 14px;
    border-radius: 0 8px 8px 0;
    font-size: 12.5px;
    margin-bottom: 14px;
}}
@media print {{
    body {{ background: white; margin: 10px; }}
    header, .summary, .report-table {{ box-shadow: none; }}
}}
@media (max-width: 700px) {{
    body {{ margin: 12px; }}
    .summary-grid {{ grid-template-columns: 1fr; }}
    .report-table {{ overflow-x: auto; }}
    table {{ min-width: 700px; }}
}}
</style>
</head>
<body>
<header>
    <h1>AWS IAM Misconfiguration Analyzer</h1>
    <p>Security Assessment Report</p>
    <p><strong>AWS Account:</strong> {account}</p>
    <p><strong>Scan ID:</strong> {scan_id}</p>
</header>

<section class="summary">
    <h2>Risk Summary</h2>
    <div class="summary-grid">
        <div class="metric">
            Risk Level
            <strong>{risk_level}</strong>
        </div>
        <div class="metric">
            Risk Score
            <strong>{risk_score}</strong>
        </div>
        <div class="metric">
            Total Findings
            <strong>{total_findings}</strong>
        </div>
    </div>
</section>

<section class="report-table">
    <h2>Security Findings</h2>
    <table>
        <thead>
            <tr>
                <th>Finding</th>
                <th>Resource</th>
                <th>Severity</th>
                <th>Status</th>
                <th>Risk Points</th>
                <th>MITRE ATT&amp;CK</th>
                <th>Recommendation</th>
            </tr>
        </thead>
        <tbody>
            {''.join(rows)}
        </tbody>
    </table>
</section>

<section class="report-table">
    <h2>Attack Path Analysis (Red-Team View)</h2>
    <div class="notice">
        Read-only, no exploitation performed. Each path below chains
        existing permission findings into a possible route to
        Administrator-equivalent access, the way an attacker or a red
        teamer would read this account. Generated by static graph
        analysis over the collected IAM data only.
    </div>
    {''.join(narrative_blocks)}
</section>

<footer>
    <p>Generated by AWS IAM Misconfiguration Analyzer.</p>
    <p>Review findings before making AWS permission changes.</p>
</footer>
</body>
</html>"""
