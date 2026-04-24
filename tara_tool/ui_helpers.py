"""Small UI-neutral helpers used by app.py."""

from __future__ import annotations

from collections.abc import Iterable
from typing import Any


def get_unique_values(items: list[dict[str, Any]], key: str) -> list[str]:
    values: set[str] = set()
    for item in items:
        value = item.get(key)
        if isinstance(value, list):
            values.update(str(v) for v in value if v)
        elif value:
            values.add(str(value))
    return sorted(values)


def threat_matches_search(threat: dict[str, Any], search_text: str) -> bool:
    if not search_text:
        return True
    needle = search_text.lower().strip()
    searchable = " ".join(
        [
            str(threat.get("id", "")),
            str(threat.get("asset_id", "")),
            str(threat.get("asset_name", "")),
            str(threat.get("cybersecurity_property", "")),
            str(threat.get("threat_description", "")),
            str(threat.get("damage_description", "")),
            str(threat.get("short_description", "")),
            " ".join(threat.get("stride_categories", [])),
            " ".join(attack.get("name", "") for attack in threat.get("mapped_attacks", [])),
        ]
    ).lower()
    return needle in searchable


def filter_threats(
    threats: list[dict[str, Any]],
    risk: str = "All",
    asset: str = "All",
    stride: str = "All",
    cybersecurity_property: str = "All",
    search_text: str = "",
) -> list[dict[str, Any]]:
    filtered: list[dict[str, Any]] = []
    for threat in threats:
        if risk != "All" and threat.get("risk_label") != risk:
            continue
        if asset != "All" and threat.get("asset_id") != asset:
            continue
        if stride != "All" and stride not in threat.get("stride_categories", []):
            continue
        if cybersecurity_property != "All" and threat.get("cybersecurity_property") != cybersecurity_property:
            continue
        if not threat_matches_search(threat, search_text):
            continue
        filtered.append(threat)
    return filtered


def build_filtered_data(parsed_data: dict[str, Any], filtered_threats: list[dict[str, Any]]) -> dict[str, Any]:
    return {
        "document_info": parsed_data.get("document_info", {}),
        "assets": parsed_data.get("assets", []),
        "total_threats": len(filtered_threats),
        "threats": filtered_threats,
        "parser_warnings": parsed_data.get("parser_warnings", []),
        "tables_found": parsed_data.get("tables_found", 0),
        "attack_mapping_settings": parsed_data.get("attack_mapping_settings", {}),
    }
