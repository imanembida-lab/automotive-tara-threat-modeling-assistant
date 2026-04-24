"""Rule-based mapping from TARA threats to automotive attack patterns.

This module does not introduce a new TARA/risk methodology. It only explains
which known automotive attack pattern is related to a parsed threat scenario.
"""

from __future__ import annotations

import json
import re
from collections import Counter
from copy import deepcopy
from pathlib import Path
from typing import Any

from .config import CATALOG_PATH


MIN_CONFIDENCE = 25


def load_attack_catalog(file_path: str | Path | None = None) -> list[dict[str, Any]]:
    """Load the automotive attack catalog from JSON.

    The default path is relative to the project root, so imports work even when
    Streamlit is launched from another directory.
    """
    path = Path(file_path) if file_path else CATALOG_PATH
    if not path.exists():
        raise FileNotFoundError(f"Attack catalog not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        catalog = json.load(file)

    if not isinstance(catalog, list):
        raise ValueError("attack_catalog.json must contain a list of attack pattern objects.")

    return catalog


def normalize_text(text: Any) -> str:
    value = str(text or "").lower()
    value = re.sub(r"[^a-z0-9+/#.-]+", " ", value)
    return re.sub(r"\s+", " ", value).strip()


def keyword_in_text(keyword: str, text: str) -> bool:
    """Match catalog keywords while limiting generic false positives.

    Short single-word keywords such as ``block`` must match as a full word,
    otherwise they would also match unrelated variants too easily. Longer and
    multi-word automotive phrases are allowed as substring matches because the
    catalog intentionally uses phrases such as ``same identifier`` or
    ``diagnostic session``.
    """
    keyword_norm = normalize_text(keyword)
    if not keyword_norm:
        return False

    if " " not in keyword_norm and len(keyword_norm) <= 5:
        return re.search(rf"\b{re.escape(keyword_norm)}\b", text) is not None

    return keyword_norm in text


def build_threat_text(threat: dict[str, Any]) -> str:
    """Build a single searchable text field from the TARA threat."""
    parts = [
        threat.get("id", ""),
        threat.get("asset_id", ""),
        threat.get("asset_name", ""),
        threat.get("cybersecurity_property", ""),
        threat.get("threat_description", ""),
        threat.get("damage_description", ""),
        threat.get("short_description", ""),
        " ".join(threat.get("stride_categories", [])),
    ]
    return normalize_text(" ".join(str(part) for part in parts))


def map_threat_to_attacks(
    threat: dict[str, Any],
    attack_catalog: list[dict[str, Any]],
    min_confidence: int = MIN_CONFIDENCE,
) -> list[dict[str, Any]]:
    """Return attack patterns mapped to one threat, sorted by confidence."""
    threat_text = build_threat_text(threat)
    threat_stride = set(threat.get("stride_categories", []))
    threat_property = normalize_text(threat.get("cybersecurity_property", ""))

    matched_attacks: list[dict[str, Any]] = []

    for attack in attack_catalog:
        score = 0
        reasons: list[str] = []
        matched_keywords = [kw for kw in attack.get("keywords", []) if keyword_in_text(kw, threat_text)]

        if matched_keywords:
            keyword_score = min(len(matched_keywords) * 12, 36)
            score += keyword_score
            reasons.append(f"Keyword evidence (+{keyword_score}): {', '.join(matched_keywords)}")

        matched_stride = sorted(threat_stride.intersection(set(attack.get("stride", []))))
        if matched_stride:
            score += 30
            reasons.append(f"STRIDE compatibility (+30): {', '.join(matched_stride)}")

        attack_surface = attack.get("attack_surface", "")
        attack_surface_match = bool(attack_surface and keyword_in_text(attack_surface, threat_text))
        if attack_surface_match:
            score += 20
            reasons.append(f"Attack surface evidence (+20): {attack_surface}")

        matched_entry_points = [
            entry for entry in attack.get("entry_points", []) if keyword_in_text(entry, threat_text)
        ]
        if matched_entry_points:
            score += 10
            reasons.append(f"Entry point evidence (+10): {', '.join(matched_entry_points)}")

        # Light domain-specific tie-breakers. These improve explainability without
        # changing the app into a risk assessment tool.
        if "availability" in threat_property and "Denial of Service" in attack.get("stride", []):
            score += 10
            reasons.append("Property alignment (+10): availability impact supports DoS-related attack pattern.")
        if "confidentiality" in threat_property and "Information Disclosure" in attack.get("stride", []):
            score += 10
            reasons.append("Property alignment (+10): confidentiality impact supports disclosure-related attack pattern.")
        if "integrity" in threat_property and "Tampering" in attack.get("stride", []):
            score += 10
            reasons.append("Property alignment (+10): integrity impact supports tampering/injection pattern.")

        confidence = min(score, 100)
        strong_textual_evidence = bool(matched_keywords or attack_surface_match)
        entry_point_evidence = bool(matched_entry_points)

        # Avoid broad mappings based only on STRIDE/property alignment. A match
        # should contain a keyword/surface clue. Entry-point-only evidence is
        # useful, but requires a stronger score because many attacks can enter
        # through OBD-II or a compromised ECU.
        if confidence >= min_confidence and (
            strong_textual_evidence or (entry_point_evidence and confidence >= 60) or confidence >= 70
        ):
            matched_attacks.append(
                {
                    "attack_id": attack.get("attack_id"),
                    "name": attack.get("name"),
                    "attack_surface": attack.get("attack_surface"),
                    "stride": attack.get("stride", []),
                    "description": attack.get("description"),
                    "entry_points": attack.get("entry_points", []),
                    "attack_path": attack.get("attack_path", []),
                    "confidence": confidence,
                    "matched_keywords": matched_keywords,
                    "mapping_reasons": reasons,
                }
            )

    matched_attacks.sort(key=lambda item: (item["confidence"], item.get("name", "")), reverse=True)
    return matched_attacks


def enrich_threats_with_attacks(
    parsed_data: dict[str, Any],
    attack_catalog: list[dict[str, Any]],
    min_confidence: int = MIN_CONFIDENCE,
) -> dict[str, Any]:
    """Add mapped attack patterns and a summary to parsed TARA data."""
    enriched_data = deepcopy(parsed_data)
    enriched_threats: list[dict[str, Any]] = []

    for threat in parsed_data.get("threats", []):
        enriched_threat = deepcopy(threat)
        enriched_threat["mapped_attacks"] = map_threat_to_attacks(
            threat, attack_catalog, min_confidence=min_confidence
        )
        enriched_threats.append(enriched_threat)

    enriched_data["threats"] = enriched_threats
    enriched_data["attack_mapping_summary"] = build_attack_summary(enriched_threats)
    enriched_data["attack_mapping_settings"] = {"min_confidence": min_confidence}
    return enriched_data


def build_attack_summary(threats: list[dict[str, Any]]) -> dict[str, Any]:
    """Build statistics for mapped attacks and attack surfaces."""
    attack_counts: Counter[str] = Counter()
    surface_counts: Counter[str] = Counter()
    mapped_count = 0

    for threat in threats:
        attacks = threat.get("mapped_attacks", [])
        if attacks:
            mapped_count += 1
        for attack in attacks:
            attack_counts[attack.get("name", "Unknown")] += 1
            surface_counts[attack.get("attack_surface", "Unknown")] += 1

    total = len(threats)
    coverage = round((mapped_count / total) * 100, 1) if total else 0.0

    return {
        "total_threats": total,
        "mapped_threats": mapped_count,
        "unmapped_threats": total - mapped_count,
        "mapping_coverage_percent": coverage,
        "attack_counts": dict(attack_counts),
        "attack_surface_counts": dict(surface_counts),
    }
