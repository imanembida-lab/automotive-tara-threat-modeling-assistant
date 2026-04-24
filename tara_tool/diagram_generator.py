"""Graphviz diagram generation for the Streamlit TARA tool."""

from __future__ import annotations

import re
import subprocess
import textwrap
from datetime import datetime
from pathlib import Path
from typing import Any

from graphviz import Digraph

from .config import ensure_graphviz_path, ensure_output_dir


RISK_COLORS = {
    "Critical": "#f4cccc",
    "High": "#fce5cd",
    "Medium": "#fff2cc",
    "Low": "#d9ead3",
    "Unknown": "#eeeeee",
}

STRIDE_COLORS = {
    "Spoofing": "#d9d2e9",
    "Tampering": "#fce5cd",
    "Repudiation": "#ead1dc",
    "Information Disclosure": "#cfe2f3",
    "Denial of Service": "#f4cccc",
    "Elevation of Privilege": "#d9ead3",
    "Unknown": "#eeeeee",
}

ARCHITECTURE_OWNERS = {
    "obd": {"diagnostic", "obd", "uds", "tester"},
    "gateway": {"gateway", "routing", "forwarded"},
    "can_bus": {"can", "timing", "freshness", "periodicity", "error", "bus-off", "bus"},
    "ecu": {"ecu", "safety", "sensor", "status", "control", "actuator", "brake", "engine", "airbag"},
}


def risk_color(risk_label: str) -> str:
    return RISK_COLORS.get(risk_label, RISK_COLORS["Unknown"])


def stride_color(stride_categories: list[str]) -> str:
    if not stride_categories:
        return STRIDE_COLORS["Unknown"]
    return STRIDE_COLORS.get(stride_categories[0], STRIDE_COLORS["Unknown"])


def safe_id(value: Any) -> str:
    """Create a safe Graphviz node ID from user-controlled values."""
    text = str(value or "unknown")
    text = re.sub(r"[^a-zA-Z0-9_]+", "_", text)
    return text.strip("_") or "unknown"


def wrap_text(text: Any, width: int = 34, max_lines: int = 3) -> str:
    """Wrap node labels so diagrams stay readable in reports."""
    clean = re.sub(r"\s+", " ", str(text or "")).strip()
    if not clean:
        return ""
    lines = textwrap.wrap(clean, width=width)
    if len(lines) > max_lines:
        lines = lines[:max_lines]
        lines[-1] = lines[-1].rstrip(".") + "..."
    return "\n".join(lines)


def make_output_base(output_name: str, output_dir: str | Path | None = None) -> Path:
    """Return a unique output path without extension."""
    ensure_graphviz_path()
    base_dir = Path(output_dir) if output_dir else ensure_output_dir()
    base_dir.mkdir(parents=True, exist_ok=True)
    safe_name = safe_id(output_name)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S_%f")
    return base_dir / f"{safe_name}_{stamp}"




def render_graph(dot: Digraph, output_base: Path, timeout_seconds: int = 60) -> dict[str, str]:
    """Render a Graphviz graph to PNG and SVG using the `dot` executable.

    The Python `graphviz` package is used to build the DOT source, but calling
    the `dot` executable directly gives clearer errors and lets us enforce a
    timeout. This is helpful on Windows when Graphviz is installed correctly but
    PATH issues or layout problems would otherwise make the Streamlit app appear
    frozen.
    """
    ensure_graphviz_path()

    source_path = output_base.with_suffix(".dot")
    png_path = output_base.with_suffix(".png")
    svg_path = output_base.with_suffix(".svg")

    source_path.write_text(dot.source, encoding="utf-8")

    for output_format, output_path in (("png", png_path), ("svg", svg_path)):
        subprocess.run(
            ["dot", f"-T{output_format}", str(source_path), "-o", str(output_path)],
            check=True,
            timeout=timeout_seconds,
            capture_output=True,
            text=True,
        )

    try:
        source_path.unlink()
    except OSError:
        pass

    return {"png": str(png_path), "svg": str(svg_path)}


def asset_owner(asset: dict[str, Any]) -> str:
    """Connect each TARA asset to the closest architecture component."""
    text = f"{asset.get('asset_name', '')} {asset.get('asset_description', '')}".lower()
    for owner, keywords in ARCHITECTURE_OWNERS.items():
        if any(keyword in text for keyword in keywords):
            return owner
    return "can_bus"


def add_architecture_node(dot: Digraph, node_id: str, icon: str, title: str, subtitle: str, color: str) -> None:
    dot.node(
        node_id,
        f"{icon} {title}\n{subtitle}",
        shape="box",
        style="rounded,filled",
        fillcolor=color,
        color="#555555",
        penwidth="1.2",
        fontsize="10",
        margin="0.08",
        width="2.1",
        height="0.62",
    )


def add_legend(dot: Digraph) -> None:
    """Add a compact legend that is readable in exported SVG/PNG."""
    dot.node(
        "legend_table",
        """<
<TABLE BORDER="1" CELLBORDER="1" CELLSPACING="0" CELLPADDING="4">
  <TR><TD BGCOLOR="#f2f2f2"><B>Legend</B></TD><TD BGCOLOR="#f2f2f2"><B>Meaning</B></TD></TR>
  <TR><TD BGCOLOR="#ffe6e6">Actor</TD><TD>External attacker/user</TD></TR>
  <TR><TD BGCOLOR="#fff2cc">OBD</TD><TD>Diagnostic entry point</TD></TR>
  <TR><TD BGCOLOR="#d9ead3">CAN</TD><TD>Twisted-pair in-vehicle bus</TD></TR>
  <TR><TD BGCOLOR="#cfe2f3">Asset</TD><TD>TARA asset</TD></TR>
  <TR><TD BGCOLOR="#f4cccc">Threat</TD><TD>Risk/STRIDE annotated threat</TD></TR>
</TABLE>
>""",
        shape="plain",
    )


def build_base_graph(comment: str, size: str = "15,8") -> Digraph:
    dot = Digraph(comment=comment, engine="dot")
    dot.attr(
        rankdir="LR",
        splines="polyline",
        overlap="false",
        concentrate="true",
        nodesep="0.35",
        ranksep="0.75",
        size=size,
        ratio="compress",
        bgcolor="white",
        dpi="180",
        outputorder="edgesfirst",
        pad="0.2",
    )
    dot.attr("node", fontname="Arial", fontsize="9")
    dot.attr("edge", fontname="Arial", fontsize="8", color="#555555", arrowsize="0.7")
    return dot


def add_architecture_layer(dot: Digraph) -> None:
    with dot.subgraph(name="cluster_architecture") as arch:
        arch.attr(
            label="Automotive System Context",
            style="rounded,dashed",
            color="#999999",
            fontname="Arial",
            fontsize="12",
            margin="12",
        )
        add_architecture_node(arch, "external_actor", "👤", "External Actor", "attacker / user", "#ffe6e6")
        add_architecture_node(arch, "diag_tool", "🛠️", "Diagnostic Tool", "tester / rogue device", "#fff2cc")
        add_architecture_node(arch, "obd", "🔌", "OBD-II Port", "diagnostic interface", "#fff2cc")
        add_architecture_node(arch, "can_bus", "🧵", "CAN Bus", "twisted-pair network", "#d9ead3")
        add_architecture_node(arch, "gateway", "🚦", "Gateway ECU", "routing / filtering", "#d9ead3")
        add_architecture_node(arch, "ecu", "⚙️", "Vehicle ECUs", "ABS / engine / BCM", "#d9ead3")

        arch.edge("external_actor", "diag_tool", label="physical / tool access")
        arch.edge("diag_tool", "obd", label="diagnostics")
        arch.edge("obd", "can_bus", label="CAN / ISO-TP")
        arch.edge("can_bus", "ecu", label="frames")
        arch.edge("can_bus", "gateway", label="domain traffic")


def generate_tara_diagram(
    parsed_data: dict[str, Any],
    output_name: str = "automotive_tara_threat_model",
    output_dir: str | Path | None = None,
) -> dict[str, str]:
    """Generate an overview diagram linking architecture, assets, and threats."""
    assets = parsed_data.get("assets", [])
    threats = parsed_data.get("threats", [])

    dot = build_base_graph("Automotive TARA Threat Model", size="16,9")
    add_architecture_layer(dot)

    threats_by_asset: dict[str, list[dict[str, Any]]] = {}
    for threat in threats:
        threats_by_asset.setdefault(threat.get("asset_id", "Unknown"), []).append(threat)

    # One cluster per asset keeps related threats close to their asset and makes
    # the exported diagram easier to read than a large flat threat cluster.
    for asset in assets:
        asset_id = asset.get("asset_id", "Unknown")
        asset_node = f"asset_{safe_id(asset_id)}"
        related_threats = threats_by_asset.get(asset_id, [])

        with dot.subgraph(name=f"cluster_asset_{safe_id(asset_id)}") as cluster:
            cluster.attr(
                label=f"{asset_id} — {wrap_text(asset.get('asset_name', ''), 42, 1)}",
                style="rounded",
                color="#6fa8dc",
                fontname="Arial",
                fontsize="11",
                margin="14",
            )
            cluster.node(
                asset_node,
                f"🧱 {asset_id}\n{wrap_text(asset.get('asset_name', ''), 34, 2)}",
                shape="box",
                style="rounded,filled",
                fillcolor="#cfe2f3",
                color="#3d85c6",
                penwidth="1.3",
                fontsize="9",
                margin="0.08",
                width="2.1",
            )

            for threat in related_threats:
                threat_id = threat.get("id", "TS-??")
                risk = threat.get("risk_label", "Unknown")
                stride = ", ".join(threat.get("stride_categories", []))
                desc = threat.get("short_description") or threat.get("threat_description", "")
                threat_node = f"threat_{safe_id(threat_id)}"

                cluster.node(
                    threat_node,
                    f"🚨 {threat_id}\nRisk: {risk}\n{wrap_text(stride, 30, 1)}\n{wrap_text(desc, 42, 2)}",
                    shape="note",
                    style="filled",
                    fillcolor=risk_color(risk),
                    color="#990000",
                    penwidth="1.1",
                    fontsize="8",
                    margin="0.07",
                    width="2.45",
                )
                cluster.edge(asset_node, threat_node, label="threatened by", color="#cc0000")

        dot.edge(asset_owner(asset), asset_node, label="relates to", color="#3d85c6")

    # Handle threats referencing missing assets so the user can still see them.
    known_assets = {asset.get("asset_id") for asset in assets}
    missing_asset_threats = [threat for threat in threats if threat.get("asset_id") not in known_assets]
    if missing_asset_threats:
        with dot.subgraph(name="cluster_unknown_asset") as cluster:
            cluster.attr(label="Threats with Unknown Asset", style="rounded", color="#999999")
            cluster.node(
                "asset_unknown",
                "🧱 Unknown Asset",
                shape="box",
                style="rounded,filled",
                fillcolor="#eeeeee",
                color="#777777",
            )
            for threat in missing_asset_threats:
                threat_node = f"threat_{safe_id(threat.get('id'))}"
                cluster.node(
                    threat_node,
                    f"🚨 {threat.get('id')}\n{wrap_text(threat.get('threat_description'), 40, 3)}",
                    shape="note",
                    style="filled",
                    fillcolor=risk_color(threat.get("risk_label", "Unknown")),
                    color="#990000",
                )
                cluster.edge("asset_unknown", threat_node, label="threatened by", color="#cc0000")
            dot.edge("can_bus", "asset_unknown", label="unresolved relation", color="#999999")

    add_legend(dot)
    dot.edge("legend_table", "external_actor", style="invis", weight="0")

    output_base = make_output_base(output_name, output_dir)
    return render_graph(dot, output_base)


def attack_step_icon(step: str, index: int, total: int) -> str:
    text = step.lower()
    if index == 0 or "attacker" in text:
        return "👤"
    if "obd" in text or "diagnostic" in text:
        return "🔌"
    if "can" in text or "bus" in text:
        return "🧵"
    if "gateway" in text:
        return "🚦"
    if "ecu" in text or index == total - 1:
        return "⚙️"
    if "data" in text or "sniff" in text or "store" in text:
        return "📦"
    return "➡️"


def generate_attack_path_diagram(
    threat: dict[str, Any],
    attack: dict[str, Any],
    output_name: str = "attack_path_diagram",
    output_dir: str | Path | None = None,
) -> dict[str, str]:
    """Generate a focused path diagram for one threat-to-attack mapping."""
    dot = build_base_graph("Automotive Attack Path", size="12,5")
    # Attack-path diagrams are intentionally simple. Keeping edges unlabeled and
    # disabling edge concentration avoids Graphviz layout problems on Windows
    # while keeping the path easy to read.
    dot.attr(ranksep="0.55", nodesep="0.3", concentrate="false")

    path = attack.get("attack_path") or [
        "Attacker",
        attack.get("attack_surface", "Attack Surface"),
        threat.get("asset_name", "Target Asset"),
    ]

    previous_node = None
    total_steps = len(path)
    for index, step in enumerate(path):
        node_id = f"step_{index}"
        fillcolor = "#d9ead3"
        border = "#6aa84f"
        if index == 0:
            fillcolor = "#ffe6e6"
            border = "#cc0000"
        elif index == total_steps - 1:
            fillcolor = "#f4cccc"
            border = "#990000"

        dot.node(
            node_id,
            f"{attack_step_icon(step, index, total_steps)} Step {index + 1}\n{wrap_text(step, 28, 2)}",
            shape="box",
            style="rounded,filled",
            fillcolor=fillcolor,
            color=border,
            penwidth="1.2",
            width="1.85",
            height="0.62",
            margin="0.07",
        )
        if previous_node is not None:
            dot.edge(previous_node, node_id)
        previous_node = node_id

    dot.node(
        "threat_result",
        f"🚨 {threat.get('id', 'TS-??')}\n{wrap_text(attack.get('name'), 32, 1)}\nRisk: {threat.get('risk_label', 'Unknown')}\nConfidence: {attack.get('confidence', 0)}%",
        shape="note",
        style="filled",
        fillcolor="#fff2cc",
        color="#bf9000",
        fontsize="8",
        margin="0.08",
    )
    if previous_node:
        dot.edge(previous_node, "threat_result")

    output_base = make_output_base(output_name, output_dir)
    return render_graph(dot, output_base)
