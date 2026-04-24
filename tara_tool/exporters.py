"""Export helpers for JSON, CSV, and Markdown."""

from __future__ import annotations

import csv
import io
import json
from typing import Any

from .tara_parser import generate_tara_markdown_report


def to_json_bytes(data: dict[str, Any]) -> bytes:
    return json.dumps(data, indent=4, ensure_ascii=False).encode("utf-8")


def threat_rows_for_csv(threats: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for threat in threats:
        rows.append(
            {
                "TS ID": threat.get("id", ""),
                "Asset ID": threat.get("asset_id", ""),
                "Asset Name": threat.get("asset_name", ""),
                "Cybersecurity Property": threat.get("cybersecurity_property", ""),
                "STRIDE": ", ".join(threat.get("stride_categories", [])),
                "Risk Label": threat.get("risk_label", ""),
                "Risk Level": threat.get("risk_level", ""),
                "Impact": threat.get("impact", ""),
                "Feasibility": threat.get("feasibility", ""),
                "Threat Description": threat.get("threat_description", ""),
                "Damage Description": threat.get("damage_description", ""),
                "Mapped Attacks": "; ".join(
                    attack.get("name", "") for attack in threat.get("mapped_attacks", [])
                ),
            }
        )
    return rows


def attack_mapping_rows(threats: list[dict[str, Any]]) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for threat in threats:
        for attack in threat.get("mapped_attacks", []):
            rows.append(
                {
                    "TS ID": threat.get("id", ""),
                    "Asset ID": threat.get("asset_id", ""),
                    "Asset Name": threat.get("asset_name", ""),
                    "STRIDE": ", ".join(threat.get("stride_categories", [])),
                    "Mapped Attack": attack.get("name", ""),
                    "Attack ID": attack.get("attack_id", ""),
                    "Attack Surface": attack.get("attack_surface", ""),
                    "Confidence": attack.get("confidence", ""),
                    "Entry Points": ", ".join(attack.get("entry_points", [])),
                    "Attack Path": " -> ".join(attack.get("attack_path", [])),
                    "Mapping Reasons": " | ".join(attack.get("mapping_reasons", [])),
                }
            )
    return rows


def rows_to_csv(rows: list[dict[str, Any]]) -> bytes:
    if not rows:
        return b""

    output = io.StringIO(newline="")
    writer = csv.DictWriter(output, fieldnames=list(rows[0].keys()))
    writer.writeheader()
    writer.writerows(rows)
    return output.getvalue().encode("utf-8-sig")


def to_markdown_report(data: dict[str, Any]) -> bytes:
    return generate_tara_markdown_report(data).encode("utf-8")
