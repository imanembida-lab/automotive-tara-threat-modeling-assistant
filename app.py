from __future__ import annotations

from collections import Counter
from pathlib import Path

import streamlit as st

from tara_tool.attack_mapper import build_attack_summary, enrich_threats_with_attacks, load_attack_catalog
from tara_tool.config import DEFAULT_WINDOWS_GRAPHVIZ_BIN, ensure_graphviz_path
from tara_tool.diagram_generator import generate_attack_path_diagram, generate_tara_diagram
from tara_tool.exporters import (
    attack_mapping_rows,
    rows_to_csv,
    threat_rows_for_csv,
    to_json_bytes,
    to_markdown_report,
)
from tara_tool.tara_parser import generate_tara_markdown_report, parse_tara_markdown
from tara_tool.ui_helpers import build_filtered_data, filter_threats, get_unique_values


st.set_page_config(page_title="Automotive TARA Threat Modeling Assistant", page_icon="🚗", layout="wide")
ensure_graphviz_path(DEFAULT_WINDOWS_GRAPHVIZ_BIN)


@st.cache_data(show_spinner=False)
def parse_uploaded_markdown(file_bytes: bytes) -> dict:
    """Decode and parse the uploaded Markdown file.

    UTF-8 is tried first. Invalid characters are ignored instead of crashing the
    app because student reports sometimes contain mixed encodings copied from
    Word/PDF tools.
    """
    text = file_bytes.decode("utf-8", errors="ignore")
    return parse_tara_markdown(text)


@st.cache_data(show_spinner=False)
def load_catalog_cached() -> list[dict]:
    return load_attack_catalog()


def show_parser_warnings(parsed_data: dict) -> None:
    warnings = parsed_data.get("parser_warnings", [])
    if warnings:
        with st.expander("Parser warnings", expanded=False):
            for warning in warnings:
                st.warning(warning)


def display_threat_details(threat: dict) -> None:
    st.write(f"**Asset:** {threat.get('asset_id', '')} — {threat.get('asset_name', '')}")
    st.write(f"**Cybersecurity Property:** {threat.get('cybersecurity_property', '')}")
    st.write(f"**STRIDE Category:** {', '.join(threat.get('stride_categories', []))}")

    reasons = threat.get("stride_mapping_reasons", [])
    if reasons:
        with st.expander("Why this STRIDE mapping was selected"):
            for reason in reasons:
                st.write(f"- {reason}")

    st.write(f"**Threat Scenario:** {threat.get('threat_description', '')}")
    st.write(f"**Damage Scenario:** {threat.get('damage_description', '')}")
    st.write(f"**Impact:** {threat.get('impact', '')}")
    st.write(f"**Feasibility:** {threat.get('feasibility', '')}")
    st.write(f"**Risk Level:** {threat.get('risk_level', '')} ({threat.get('risk_label', '')})")
    st.write(f"**Treatment:** {threat.get('treatment', '')}")

    if threat.get("proposed_measures"):
        st.write(f"**Proposed Measures:** {threat.get('proposed_measures')}")

    goals = threat.get("cybersecurity_goals", [])
    if goals:
        st.write("**Cybersecurity Goal(s):**")
        for goal in goals:
            st.write(f"- {goal.get('goal_id')} ({goal.get('cal')}): {goal.get('goal')}")


def render_download_for_diagram(paths: dict[str, str], base_name: str) -> None:
    col_png, col_svg = st.columns(2)
    with col_png:
        with open(paths["png"], "rb") as file:
            st.download_button(
                "⬇️ Download PNG",
                data=file,
                file_name=f"{base_name}.png",
                mime="image/png",
                use_container_width=True,
            )
    with col_svg:
        with open(paths["svg"], "rb") as file:
            st.download_button(
                "⬇️ Download SVG",
                data=file,
                file_name=f"{base_name}.svg",
                mime="image/svg+xml",
                use_container_width=True,
            )


def main() -> None:
    st.title("🚗 Automotive TARA Threat Modeling Assistant")
    st.caption("Upload TARA Markdown → Extract threats → STRIDE mapping → Automotive attack mapping → Diagrams → Export")

    with st.sidebar:
        st.header("Input")
        tara_file = st.file_uploader("Upload your TARA analysis (.md or .txt)", type=["md", "txt"])
        st.caption("The parser expects pipe-style Markdown tables similar to your TARA report.")

    if tara_file is None:
        st.info("Upload your TARA Markdown file to start the analysis.")
        st.markdown(
            """
            **What this tool does**

            1. Extracts assets and threat scenarios from Markdown tables.  
            2. Maps threats to STRIDE categories using transparent rules.  
            3. Maps threats to automotive attack patterns from `data/attack_catalog.json`.  
            4. Generates Graphviz diagrams and exportable reports.
            """
        )
        return

    try:
        with st.spinner("Parsing TARA Markdown and mapping attack patterns..."):
            parsed_data = parse_uploaded_markdown(tara_file.getvalue())
            attack_catalog = load_catalog_cached()
            parsed_data = enrich_threats_with_attacks(parsed_data, attack_catalog)
    except Exception as exc:
        st.error("The uploaded file could not be processed.")
        st.info("Check that the file is a Markdown/TXT file and that `data/attack_catalog.json` is present.")
        with st.expander("Technical details"):
            st.exception(exc)
        return

    threats = parsed_data.get("threats", [])
    assets = parsed_data.get("assets", [])
    document_info = parsed_data.get("document_info", {})

    with st.sidebar:
        st.header("Filters")
        risk_options = ["All"] + get_unique_values(threats, "risk_label")
        asset_options = ["All"] + get_unique_values(threats, "asset_id")
        property_options = ["All"] + get_unique_values(threats, "cybersecurity_property")
        stride_options = ["All"] + sorted({cat for threat in threats for cat in threat.get("stride_categories", [])})

        selected_risk = st.selectbox("Risk level", risk_options)
        selected_asset = st.selectbox("Asset", asset_options)
        selected_stride = st.selectbox("STRIDE category", stride_options)
        selected_property = st.selectbox("Cybersecurity property", property_options)
        search_text = st.text_input("Search TS ID, asset, attack, or keyword")

    filtered_threats = filter_threats(
        threats,
        risk=selected_risk,
        asset=selected_asset,
        stride=selected_stride,
        cybersecurity_property=selected_property,
        search_text=search_text,
    )
    filtered_data = build_filtered_data(parsed_data, filtered_threats)
    filtered_summary = build_attack_summary(filtered_threats)

    show_parser_warnings(parsed_data)

    tab_dashboard, tab_assets, tab_threats, tab_attack, tab_stride, tab_diagrams, tab_export, tab_catalog = st.tabs(
        [
            "📊 Dashboard",
            "🧱 Assets",
            "🚨 Threats",
            "🛣️ Attack Mapping",
            "🧭 STRIDE Mapping",
            "🧩 Diagrams",
            "📤 Export",
            "📚 Attack Catalog",
        ]
    )

    with tab_dashboard:
        st.subheader("Dashboard")
        risk_counts = Counter(threat.get("risk_label", "Unknown") for threat in threats)
        stride_counts = Counter(cat for threat in threats for cat in threat.get("stride_categories", []))
        attack_summary = parsed_data.get("attack_mapping_summary", {})

        col1, col2, col3, col4, col5 = st.columns(5)
        col1.metric("Assets", len(assets))
        col2.metric("Threats", len(threats))
        col3.metric("Filtered", len(filtered_threats))
        col4.metric("Mapped", attack_summary.get("mapped_threats", 0))
        col5.metric("Coverage", f"{attack_summary.get('mapping_coverage_percent', 0)}%")

        st.divider()
        col_a, col_b = st.columns(2)
        with col_a:
            st.subheader("Risk Distribution")
            if risk_counts:
                st.bar_chart(dict(risk_counts))
            else:
                st.info("No risk data available.")
        with col_b:
            st.subheader("STRIDE Distribution")
            if stride_counts:
                st.bar_chart(dict(stride_counts))
            else:
                st.info("No STRIDE data available.")

        st.subheader("Filtered Attack Mapping Coverage")
        fc1, fc2, fc3 = st.columns(3)
        fc1.metric("Mapped threats", filtered_summary.get("mapped_threats", 0))
        fc2.metric("Unmapped threats", filtered_summary.get("unmapped_threats", 0))
        fc3.metric("Coverage", f"{filtered_summary.get('mapping_coverage_percent', 0)}%")

    with tab_assets:
        st.subheader("Extracted Assets")
        if document_info:
            with st.expander("Document information", expanded=False):
                st.json(document_info)

        if assets:
            st.dataframe(assets, use_container_width=True, hide_index=True)
        else:
            st.warning("No assets detected. Check the asset table headers in the Markdown file.")

    with tab_threats:
        st.subheader("Extracted Threat Scenarios")
        if not filtered_threats:
            st.warning("No threats match the selected filters.")
        else:
            for threat in filtered_threats:
                title = threat.get("short_description") or threat.get("threat_description") or "Untitled threat"
                with st.expander(f"{threat.get('id')} — {title}"):
                    display_threat_details(threat)

    with tab_attack:
        st.subheader("Automotive Attack Mapping")
        st.caption(
            "Mappings are rule-based and explainable: each confidence score is derived from keywords, STRIDE compatibility, attack surface, entry point, and property alignment."
        )

        col_cov1, col_cov2, col_cov3 = st.columns(3)
        col_cov1.metric("Mapped Threats", filtered_summary.get("mapped_threats", 0))
        col_cov2.metric("Unmapped Threats", filtered_summary.get("unmapped_threats", 0))
        col_cov3.metric("Mapping Coverage", f"{filtered_summary.get('mapping_coverage_percent', 0)}%")

        col_attack, col_surface = st.columns(2)
        with col_attack:
            st.subheader("Mapped Attack Patterns")
            attack_counts = filtered_summary.get("attack_counts", {})
            if attack_counts:
                st.bar_chart(attack_counts)
            else:
                st.info("No attack patterns mapped for this filter.")
        with col_surface:
            st.subheader("Attack Surfaces")
            surface_counts = filtered_summary.get("attack_surface_counts", {})
            if surface_counts:
                st.bar_chart(surface_counts)
            else:
                st.info("No attack surfaces mapped for this filter.")

        st.divider()
        st.subheader("Threat → Attack Pattern Traceability")
        for threat in filtered_threats:
            attacks = threat.get("mapped_attacks", [])
            title = threat.get("short_description") or threat.get("threat_description") or "Untitled threat"
            with st.expander(f"{threat.get('id')} — {title}"):
                st.write(f"**Asset:** {threat.get('asset_id')} — {threat.get('asset_name')}")
                st.write(f"**STRIDE:** {', '.join(threat.get('stride_categories', []))}")
                st.write(f"**Risk:** {threat.get('risk_label')}")

                if not attacks:
                    st.warning("No attack pattern mapped. Consider adding catalog keywords if this should match a known automotive pattern.")
                    continue

                for attack in attacks:
                    st.markdown(f"#### {attack.get('name')} — {attack.get('confidence')}%")
                    col_left, col_right = st.columns(2)
                    with col_left:
                        st.write(f"**Attack ID:** {attack.get('attack_id')}")
                        st.write(f"**Attack Surface:** {attack.get('attack_surface')}")
                        st.write(f"**STRIDE:** {', '.join(attack.get('stride', []))}")
                    with col_right:
                        st.write(f"**Entry Points:** {', '.join(attack.get('entry_points', []))}")
                        st.write(f"**Attack Path:** {' → '.join(attack.get('attack_path', []))}")
                    st.write(f"**Description:** {attack.get('description')}")

                    if attack.get("mapping_reasons"):
                        st.write("**Why mapped:**")
                        for reason in attack.get("mapping_reasons", []):
                            st.write(f"- {reason}")
                    st.divider()

        rows = attack_mapping_rows(filtered_threats)
        st.subheader("Exportable Attack Mapping Table")
        if rows:
            st.dataframe(rows, use_container_width=True, hide_index=True)
            st.download_button(
                "⬇️ Download Attack Mapping CSV",
                data=rows_to_csv(rows),
                file_name="attack_mapping.csv",
                mime="text/csv",
                use_container_width=True,
            )
        else:
            st.info("No mapped attacks to export for the selected filter.")

    with tab_stride:
        st.subheader("STRIDE Mapping")
        mapping_rows = []
        for threat in filtered_threats:
            mapping_rows.append(
                {
                    "TS ID": threat.get("id"),
                    "Asset": threat.get("asset_id"),
                    "Asset Name": threat.get("asset_name"),
                    "Cybersecurity Property": threat.get("cybersecurity_property"),
                    "STRIDE Category": ", ".join(threat.get("stride_categories", [])),
                    "Reasoning": " | ".join(threat.get("stride_mapping_reasons", [])),
                    "Risk": threat.get("risk_label"),
                    "Short Description": threat.get("short_description") or threat.get("threat_description"),
                }
            )
        if mapping_rows:
            st.dataframe(mapping_rows, use_container_width=True, hide_index=True)
        else:
            st.warning("No STRIDE mapping available for the selected filters.")

    with tab_diagrams:
        st.subheader("Graphviz Diagrams")
        st.write("Use SVG export for the best quality in reports. PNG is generated at higher DPI for quick preview.")

        diagram_type = st.radio("Diagram type", ["TARA overview", "Attack path"], horizontal=True)

        if diagram_type == "TARA overview":
            diagram_scope = st.radio("Diagram scope", ["Filtered threats", "All threats"], horizontal=True)
            diagram_input = filtered_data if diagram_scope == "Filtered threats" else parsed_data
            diagram_threat_count = len(diagram_input.get("threats", []))
            if diagram_threat_count > 25:
                st.warning("This diagram contains many threats. Use filters for a cleaner one-page view.")

            if st.button("🧩 Generate TARA Overview Diagram", use_container_width=True):
                try:
                    with st.spinner("Generating Graphviz diagram..."):
                        paths = generate_tara_diagram(diagram_input)
                    st.image(paths["png"], caption="Automotive TARA Threat Diagram", use_container_width=True)
                    render_download_for_diagram(paths, "tara_threat_diagram")
                except Exception as exc:
                    st.error("Diagram generation failed.")
                    st.info("Make sure Graphviz is installed and that `C:\\Program Files\\Graphviz\\bin` is on PATH.")
                    with st.expander("Technical details"):
                        st.exception(exc)

        else:
            mapped_threats = [threat for threat in filtered_threats if threat.get("mapped_attacks")]
            if not mapped_threats:
                st.warning("No mapped threats are available for the selected filters.")
            else:
                threat_options = {f"{threat.get('id')} — {threat.get('short_description') or threat.get('threat_description')}": threat for threat in mapped_threats}
                selected_threat_label = st.selectbox("Threat scenario", list(threat_options.keys()))
                selected_threat = threat_options[selected_threat_label]
                attack_options = {f"{attack.get('name')} ({attack.get('confidence')}%)": attack for attack in selected_threat.get("mapped_attacks", [])}
                selected_attack_label = st.selectbox("Attack pattern", list(attack_options.keys()))
                selected_attack = attack_options[selected_attack_label]

                if st.button("🛣️ Generate Attack Path Diagram", use_container_width=True):
                    try:
                        with st.spinner("Generating attack path diagram..."):
                            paths = generate_attack_path_diagram(
                                selected_threat,
                                selected_attack,
                                output_name=f"attack_path_{selected_threat.get('id')}_{selected_attack.get('attack_id')}",
                            )
                        st.image(paths["png"], caption="Automotive Attack Path Diagram", use_container_width=True)
                        render_download_for_diagram(paths, f"{selected_threat.get('id')}_{selected_attack.get('attack_id')}")
                    except Exception as exc:
                        st.error("Attack path diagram generation failed.")
                        st.info("Make sure Graphviz is installed and available on PATH.")
                        with st.expander("Technical details"):
                            st.exception(exc)

    with tab_export:
        st.subheader("Export Results")
        export_scope = st.radio("Export scope", ["Filtered threats", "All threats"], horizontal=True)
        export_data = filtered_data if export_scope == "Filtered threats" else parsed_data
        report = generate_tara_markdown_report(export_data)

        col_json, col_md, col_csv = st.columns(3)
        with col_json:
            st.download_button(
                "⬇️ Download JSON",
                data=to_json_bytes(export_data),
                file_name="tara_threats.json",
                mime="application/json",
                use_container_width=True,
            )
        with col_md:
            st.download_button(
                "⬇️ Download Markdown Report",
                data=to_markdown_report(export_data),
                file_name="tara_threat_report.md",
                mime="text/markdown",
                use_container_width=True,
            )
        with col_csv:
            st.download_button(
                "⬇️ Download Threats CSV",
                data=rows_to_csv(threat_rows_for_csv(export_data.get("threats", []))),
                file_name="tara_threats.csv",
                mime="text/csv",
                use_container_width=True,
            )

        st.divider()
        st.subheader("Report Preview")
        st.markdown(report)

    with tab_catalog:
        st.subheader("Automotive Attack Catalog")
        catalog_rows = []
        for attack in attack_catalog:
            catalog_rows.append(
                {
                    "Attack ID": attack.get("attack_id"),
                    "Name": attack.get("name"),
                    "Attack Surface": attack.get("attack_surface"),
                    "STRIDE": ", ".join(attack.get("stride", [])),
                    "Entry Points": ", ".join(attack.get("entry_points", [])),
                    "Keywords": ", ".join(attack.get("keywords", [])),
                    "Description": attack.get("description"),
                }
            )
        if catalog_rows:
            st.dataframe(catalog_rows, use_container_width=True, hide_index=True)
        else:
            st.info("No attacks found in data/attack_catalog.json.")


if __name__ == "__main__":
    main()
