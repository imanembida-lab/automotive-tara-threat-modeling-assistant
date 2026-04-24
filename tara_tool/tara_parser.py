"""Markdown parser for automotive TARA reports.

The parser keeps the original project logic: it extracts assets, threat
scenarios, impacts, treatments, cybersecurity goals, and STRIDE mappings from
Markdown tables. The implementation is slightly more tolerant than the original:
headers are normalized, common header variants are accepted, and parsing
warnings are returned instead of causing the UI to crash.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from pathlib import Path
from typing import Any


CANONICAL_HEADERS = {
    "field": "Field",
    "value": "Value",
    "assetid": "Asset ID",
    "asset": "Asset ID",
    "assetname": "Asset Name",
    "assetdescription": "Asset Description",
    "descriptionasset": "Asset Description",
    "c": "C",
    "confidentiality": "C",
    "i": "I",
    "integrity": "I",
    "a": "A",
    "availability": "A",
    "tsid": "TS ID",
    "threatscenarioid": "TS ID",
    "relatedassetid": "Related Asset ID",
    "relatedasset": "Related Asset ID",
    "cybersecuritypropertyviolated": "Cybersecurity Property Violated",
    "securitypropertyviolated": "Cybersecurity Property Violated",
    "propertyviolated": "Cybersecurity Property Violated",
    "threatscenariodescription": "Threat Scenario Description",
    "threatscenario": "Threat Scenario Description",
    "damagescenariodescription": "Damage Scenario Description",
    "damagescenario": "Damage Scenario Description",
    "ssafety": "S (Safety)",
    "safety": "S (Safety)",
    "ffinancial": "F (Financial)",
    "financial": "F (Financial)",
    "ooperational": "O (Operational)",
    "operational": "O (Operational)",
    "pprivacy": "P (Privacy)",
    "privacy": "P (Privacy)",
    "overallimpactlevel": "Overall Impact Level",
    "impactlevel": "Overall Impact Level",
    "risklevel": "Risk Level",
    "treatmentoption": "Treatment Option",
    "treatment": "Treatment",
    "proposedmeasures": "Proposed Measure(s)",
    "proposedmeasure": "Proposed Measure(s)",
    "goalid": "Goal ID",
    "cybersecuritygoal": "Cybersecurity Goal",
    "relatedtsids": "Related TS ID(s)",
    "relatedtsid": "Related TS ID(s)",
    "cal": "CAL",
    "rationale": "Rationale",
    "threatscenarioshort": "Threat Scenario (Short)",
    "shortthreatscenario": "Threat Scenario (Short)",
    "shortdescription": "Threat Scenario (Short)",
    "impact": "Impact",
    "feasibility": "Feasibility",
    "cybersecuritygoals": "Cybersecurity Goal(s)",
    "cybersecuritygoalslinked": "Cybersecurity Goal(s)",
}

RISK_LABEL_ORDER = ["Critical", "High", "Medium", "Low", "Unknown"]


def clean_cell(text: Any) -> str:
    """Clean Markdown table cell text without changing the meaning."""
    if text is None:
        return ""

    value = str(text).strip()
    value = value.replace("\\|", "|")
    value = re.sub(r"<br\s*/?>", " ", value, flags=re.IGNORECASE)
    value = re.sub(r"<[^>]+>", " ", value)
    value = value.replace("**", "").replace("__", "")
    value = value.replace("`", "")
    value = re.sub(r"\[(.*?)\]\([^)]*\)", r"\1", value)  # markdown links
    value = re.sub(r"\s+", " ", value)
    return value.strip()


def normalize_header(header: str) -> str:
    """Convert a table header to a stable key used for alias matching."""
    header = clean_cell(header).lower()
    header = header.replace("&", "and")
    return re.sub(r"[^a-z0-9]+", "", header)


def canonical_header(header: str) -> str:
    """Return the known canonical header name, or the cleaned original header."""
    normalized = normalize_header(header)
    return CANONICAL_HEADERS.get(normalized, clean_cell(header))


def split_markdown_row(line: str) -> list[str]:
    """Split a Markdown table row while respecting escaped pipe characters."""
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|"):
        line = line[:-1]

    cells: list[str] = []
    current: list[str] = []
    escaped = False

    for char in line:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == "|":
            cells.append("".join(current))
            current = []
        else:
            current.append(char)

    cells.append("".join(current))
    return [clean_cell(cell) for cell in cells]


def is_table_separator(line: str) -> bool:
    """Return True for Markdown separator rows such as |---|:---:|."""
    cells = split_markdown_row(line)
    return bool(cells) and all(re.fullmatch(r":?-{3,}:?", cell.strip()) for cell in cells)


def parse_markdown_tables(md_text: str) -> list[dict[str, Any]]:
    """Extract Markdown tables as dictionaries with canonical header names."""
    lines = md_text.splitlines()
    raw_tables: list[list[str]] = []
    current: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("|") and stripped.endswith("|"):
            current.append(line)
        else:
            if len(current) >= 2:
                raw_tables.append(current)
            current = []

    if len(current) >= 2:
        raw_tables.append(current)

    parsed_tables: list[dict[str, Any]] = []

    for table_lines in raw_tables:
        headers = [canonical_header(header) for header in split_markdown_row(table_lines[0])]
        if not headers:
            continue

        start_index = 1
        if len(table_lines) > 1 and is_table_separator(table_lines[1]):
            start_index = 2

        rows: list[dict[str, str]] = []
        for row_line in table_lines[start_index:]:
            if is_table_separator(row_line):
                continue

            cells = split_markdown_row(row_line)
            if len(cells) < len(headers):
                cells += [""] * (len(headers) - len(cells))
            elif len(cells) > len(headers):
                # Keep the row usable even if one description contains an unescaped pipe.
                cells = cells[: len(headers) - 1] + [" | ".join(cells[len(headers) - 1 :])]

            rows.append(dict(zip(headers, cells)))

        parsed_tables.append({"headers": headers, "rows": rows})

    return parsed_tables


def find_table(tables: list[dict[str, Any]], required_headers: list[str]) -> list[dict[str, str]]:
    """Find a table containing all required canonical headers."""
    required = {canonical_header(header) for header in required_headers}
    for table in tables:
        headers = set(table.get("headers", []))
        if required.issubset(headers):
            return table.get("rows", [])
    return []


def extract_document_info(tables: list[dict[str, Any]]) -> dict[str, str]:
    rows = find_table(tables, ["Field", "Value"])
    info: dict[str, str] = {}
    for row in rows:
        field = clean_cell(row.get("Field", ""))
        value = clean_cell(row.get("Value", ""))
        if field:
            info[field] = value
    return info


def normalize_ts_id(ts_id: Any) -> str:
    """Normalize threat scenario IDs such as TS-9, TS9, or ts_09 to TS-09."""
    value = clean_cell(ts_id)
    match = re.search(r"TS\s*[-_]?\s*(\d+)", value, re.IGNORECASE)
    if not match:
        return value
    return f"TS-{int(match.group(1)):02d}"


def normalize_asset_id(asset_id: Any) -> str:
    """Normalize asset IDs lightly while preserving the user's naming scheme."""
    value = clean_cell(asset_id)
    match = re.search(r"A\s*[-_]?\s*(\d+)", value, re.IGNORECASE)
    if match:
        return f"A-{int(match.group(1)):02d}"
    return value


def is_checked(value: Any) -> bool:
    """Accept common ways of marking CIA properties in Markdown tables."""
    text = clean_cell(value).lower()
    return text in {"✓", "✔", "x", "yes", "true", "1", "oui", "y"} or "✓" in text or "✔" in text


def classify_stride_with_reasons(property_violated: str, description: str) -> tuple[list[str], list[str]]:
    """Map TARA wording to STRIDE categories and explain why.

    This remains rule-based and intentionally simple. It is not a new risk
    methodology; it is only a transparent classification layer for the UI.
    """
    prop = clean_cell(property_violated).lower()
    desc = clean_cell(description).lower()
    text = f"{prop} {desc}"

    categories: list[str] = []
    reasons: list[str] = []

    def add(category: str, reason: str) -> None:
        if category not in categories:
            categories.append(category)
            reasons.append(reason)

    if "confidentiality" in prop:
        add("Information Disclosure", "Confidentiality is the violated property.")

    if "availability" in prop:
        add("Denial of Service", "Availability is the violated property.")

    if "integrity" in prop:
        if any(term in text for term in ["pretend", "masquerade", "impersonate", "spoof", "same identifier"]):
            add("Spoofing", "Threat text indicates ECU impersonation or identity misuse.")
        add("Tampering", "Integrity is the violated property, indicating unauthorized modification or injection.")

    if any(term in text for term in ["diagnostic session", "security access", "reprogramming", "unauthorized diagnostic", "privilege"]):
        add("Elevation of Privilege", "Diagnostic/security access wording suggests unauthorized privileged capability.")

    if any(term in text for term in ["log", "audit", "traceability", "deny having"]):
        add("Repudiation", "Threat text mentions evidence, logging, or traceability concerns.")

    if not categories:
        add("Unknown", "No supported STRIDE rule matched the property or description.")

    return categories, reasons


def classify_stride(property_violated: str, description: str) -> list[str]:
    """Backward-compatible STRIDE helper returning only categories."""
    categories, _ = classify_stride_with_reasons(property_violated, description)
    return categories


def risk_label(risk_level: Any) -> str:
    """Convert numeric or textual risk values to a readable label."""
    value = clean_cell(risk_level)
    lowered = value.lower()

    if "critical" in lowered:
        return "Critical"
    if "high" in lowered:
        return "High"
    if "medium" in lowered or "moderate" in lowered:
        return "Medium"
    if "low" in lowered:
        return "Low"

    match = re.search(r"\d+", value)
    if not match:
        return "Unknown"

    numeric = int(match.group(0))
    if numeric >= 5:
        return "Critical"
    if numeric == 4:
        return "High"
    if numeric == 3:
        return "Medium"
    if numeric in {1, 2}:
        return "Low"
    return "Unknown"


def parse_tara_markdown(md_text: str) -> dict[str, Any]:
    """Parse a TARA Markdown document into structured data used by the app."""
    warnings: list[str] = []
    tables = parse_markdown_tables(md_text)

    if not tables:
        warnings.append("No Markdown tables were detected. The parser expects pipe-style Markdown tables.")

    document_info = extract_document_info(tables)

    assets_rows = find_table(tables, ["Asset ID", "Asset Name", "Asset Description", "C", "I", "A"])
    threat_rows = find_table(
        tables,
        [
            "TS ID",
            "Related Asset ID",
            "Cybersecurity Property Violated",
            "Threat Scenario Description",
            "Damage Scenario Description",
        ],
    )
    impact_rows = find_table(
        tables,
        ["TS ID", "S (Safety)", "F (Financial)", "O (Operational)", "P (Privacy)", "Overall Impact Level"],
    )
    treatment_rows = find_table(tables, ["TS ID", "Risk Level", "Treatment Option", "Proposed Measure(s)"])
    goals_rows = find_table(tables, ["Goal ID", "Cybersecurity Goal", "Related TS ID(s)", "CAL", "Rationale"])
    summary_rows = find_table(
        tables,
        ["TS ID", "Threat Scenario (Short)", "Impact", "Feasibility", "Risk Level", "Treatment", "Cybersecurity Goal(s)"],
    )

    if not assets_rows:
        warnings.append("Asset table not found or required headers are missing.")
    if not threat_rows:
        warnings.append("Threat scenario table not found or required headers are missing.")

    assets: dict[str, dict[str, Any]] = {}
    for row in assets_rows:
        asset_id = normalize_asset_id(row.get("Asset ID", ""))
        if asset_id:
            assets[asset_id] = {
                "asset_id": asset_id,
                "asset_name": clean_cell(row.get("Asset Name", "")),
                "asset_description": clean_cell(row.get("Asset Description", "")),
                "confidentiality": is_checked(row.get("C", "")),
                "integrity": is_checked(row.get("I", "")),
                "availability": is_checked(row.get("A", "")),
            }

    impacts: dict[str, dict[str, str]] = {}
    for row in impact_rows:
        ts_id = normalize_ts_id(row.get("TS ID", ""))
        if ts_id:
            impacts[ts_id] = {
                "safety": clean_cell(row.get("S (Safety)", "")),
                "financial": clean_cell(row.get("F (Financial)", "")),
                "operational": clean_cell(row.get("O (Operational)", "")),
                "privacy": clean_cell(row.get("P (Privacy)", "")),
                "overall_impact": clean_cell(row.get("Overall Impact Level", "")),
            }

    treatments: dict[str, dict[str, str]] = {}
    for row in treatment_rows:
        ts_id = normalize_ts_id(row.get("TS ID", ""))
        if ts_id:
            treatments[ts_id] = {
                "risk_level": clean_cell(row.get("Risk Level", "")),
                "treatment": clean_cell(row.get("Treatment Option", "")),
                "proposed_measures": clean_cell(row.get("Proposed Measure(s)", "")),
            }

    summaries: dict[str, dict[str, str]] = {}
    for row in summary_rows:
        ts_id = normalize_ts_id(row.get("TS ID", ""))
        if ts_id:
            summaries[ts_id] = {
                "short_description": clean_cell(row.get("Threat Scenario (Short)", "")),
                "impact": clean_cell(row.get("Impact", "")),
                "feasibility": clean_cell(row.get("Feasibility", "")),
                "risk_level": clean_cell(row.get("Risk Level", "")),
                "treatment": clean_cell(row.get("Treatment", "")),
                "cybersecurity_goals": clean_cell(row.get("Cybersecurity Goal(s)", "")),
            }

    goals_by_ts: dict[str, list[dict[str, str]]] = {}
    for row in goals_rows:
        goal_id = clean_cell(row.get("Goal ID", ""))
        goal_text = clean_cell(row.get("Cybersecurity Goal", ""))
        related_ts = clean_cell(row.get("Related TS ID(s)", ""))
        cal = clean_cell(row.get("CAL", ""))
        rationale = clean_cell(row.get("Rationale", ""))

        ts_ids = re.findall(r"TS\s*[-_]?\s*\d+", related_ts, flags=re.IGNORECASE)
        for ts in ts_ids:
            normalized_ts = normalize_ts_id(ts)
            goals_by_ts.setdefault(normalized_ts, []).append(
                {"goal_id": goal_id, "goal": goal_text, "cal": cal, "rationale": rationale}
            )

    threats: list[dict[str, Any]] = []
    for row in threat_rows:
        ts_id = normalize_ts_id(row.get("TS ID", ""))
        asset_id = normalize_asset_id(row.get("Related Asset ID", ""))
        property_violated = clean_cell(row.get("Cybersecurity Property Violated", ""))
        threat_description = clean_cell(row.get("Threat Scenario Description", ""))
        damage_description = clean_cell(row.get("Damage Scenario Description", ""))

        if not ts_id:
            continue

        if asset_id and asset_id not in assets:
            warnings.append(f"{ts_id} references unknown asset '{asset_id}'.")

        impact_data = impacts.get(ts_id, {})
        treatment_data = treatments.get(ts_id, {})
        summary_data = summaries.get(ts_id, {})

        risk_level_value = summary_data.get("risk_level") or treatment_data.get("risk_level") or ""
        stride_categories, stride_reasons = classify_stride_with_reasons(property_violated, threat_description)

        threats.append(
            {
                "id": ts_id,
                "asset_id": asset_id,
                "asset_name": assets.get(asset_id, {}).get("asset_name", ""),
                "cybersecurity_property": property_violated,
                "stride_categories": stride_categories,
                "stride_mapping_reasons": stride_reasons,
                "threat_description": threat_description,
                "damage_description": damage_description,
                "short_description": summary_data.get("short_description", ""),
                "impact": summary_data.get("impact") or impact_data.get("overall_impact", ""),
                "safety_impact": impact_data.get("safety", ""),
                "financial_impact": impact_data.get("financial", ""),
                "operational_impact": impact_data.get("operational", ""),
                "privacy_impact": impact_data.get("privacy", ""),
                "feasibility": summary_data.get("feasibility", ""),
                "risk_level": risk_level_value,
                "risk_label": risk_label(risk_level_value),
                "treatment": summary_data.get("treatment") or treatment_data.get("treatment", ""),
                "proposed_measures": treatment_data.get("proposed_measures", ""),
                "cybersecurity_goals": goals_by_ts.get(ts_id, []),
            }
        )

    return {
        "document_info": document_info,
        "assets": list(assets.values()),
        "total_threats": len(threats),
        "threats": threats,
        "parser_warnings": sorted(set(warnings)),
        "tables_found": len(tables),
    }


def generate_tara_markdown_report(parsed_data: dict[str, Any]) -> str:
    """Generate a readable Markdown report from parsed and mapped TARA data."""
    info = parsed_data.get("document_info", {})
    assets = parsed_data.get("assets", [])
    threats = parsed_data.get("threats", [])

    report: list[str] = []
    report.append("# TARA Threat Extraction Report\n")

    report.append("## 1. Document Information\n")
    if info:
        for key, value in info.items():
            report.append(f"- **{key}:** {value}")
    else:
        report.append("No document information table was detected.")

    report.append("\n## 2. Extraction Summary\n")
    report.append(f"- **Total Assets:** {len(assets)}")
    report.append(f"- **Total Threat Scenarios:** {len(threats)}")

    risk_counts = Counter(threat.get("risk_label", "Unknown") for threat in threats)
    report.append("\n| Risk Level | Count |")
    report.append("|---|---:|")
    for label in RISK_LABEL_ORDER:
        if risk_counts.get(label, 0):
            report.append(f"| {label} | {risk_counts[label]} |")

    report.append("\n## 3. Extracted Threat Scenarios\n")
    if not threats:
        report.append("No threat scenarios were extracted.")

    for threat in threats:
        title = threat.get("short_description") or threat.get("threat_description") or "Untitled threat"
        report.append(f"### {threat.get('id', 'TS-??')} — {title}\n")
        report.append(f"- **Asset:** {threat.get('asset_id', '')} — {threat.get('asset_name', '')}")
        report.append(f"- **Cybersecurity Property:** {threat.get('cybersecurity_property', '')}")
        report.append(f"- **STRIDE Category:** {', '.join(threat.get('stride_categories', []))}")
        if threat.get("stride_mapping_reasons"):
            report.append("- **STRIDE Reasoning:**")
            for reason in threat.get("stride_mapping_reasons", []):
                report.append(f"  - {reason}")
        report.append(f"- **Threat Scenario:** {threat.get('threat_description', '')}")
        report.append(f"- **Damage Scenario:** {threat.get('damage_description', '')}")
        report.append(f"- **Impact:** {threat.get('impact', '')}")
        report.append(f"- **Feasibility:** {threat.get('feasibility', '')}")
        report.append(f"- **Risk Level:** {threat.get('risk_level', '')} ({threat.get('risk_label', '')})")
        report.append(f"- **Treatment:** {threat.get('treatment', '')}")

        attacks = threat.get("mapped_attacks", [])
        if attacks:
            report.append("- **Mapped Automotive Attack Pattern(s):**")
            for attack in attacks:
                report.append(
                    f"  - {attack.get('attack_id')} — {attack.get('name')} "
                    f"({attack.get('confidence')}% confidence, surface: {attack.get('attack_surface')})"
                )

        goals = threat.get("cybersecurity_goals", [])
        if goals:
            report.append("- **Cybersecurity Goal(s):**")
            for goal in goals:
                report.append(f"  - {goal.get('goal_id')} ({goal.get('cal')}): {goal.get('goal')}")

        report.append("")

    warnings = parsed_data.get("parser_warnings", [])
    if warnings:
        report.append("\n## 4. Parser Warnings\n")
        for warning in warnings:
            report.append(f"- {warning}")

    return "\n".join(report)


def save_json(data: dict[str, Any], output_path: str | Path) -> None:
    """Save structured data as UTF-8 JSON."""
    with Path(output_path).open("w", encoding="utf-8") as file:
        json.dump(data, file, indent=4, ensure_ascii=False)
