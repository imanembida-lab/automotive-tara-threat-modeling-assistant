# Automotive TARA Threat Modeling Assistant

A lightweight Streamlit application for analyzing an automotive **TARA** report written in Markdown.

The tool parses assets and threat scenarios, maps threats to **STRIDE**, links them to automotive attack patterns, visualizes attack paths with **Graphviz**, and exports the results for documentation or reporting.

This project is designed for students, researchers, and engineers working on automotive cybersecurity, especially projects based on **ISO/SAE 21434-style TARA documentation**.

---

## Features

- Upload a TARA analysis in Markdown or TXT format.
- Parse assets, threat scenarios, impact values, treatment information, and cybersecurity goals from Markdown tables.
- Map threat scenarios to STRIDE categories:
  - Spoofing
  - Tampering
  - Repudiation
  - Information Disclosure
  - Denial of Service
  - Elevation of Privilege
- Map threats to automotive attack patterns using a JSON catalog.
- Explain why each STRIDE or automotive attack mapping was selected.
- Show attack surfaces and mapping coverage.
- Filter threats by STRIDE, risk level, cybersecurity property, and asset.
- Generate Graphviz attack-path diagrams.
- Export results as JSON, Markdown, CSV, PNG, and SVG.

---

## What this tool is for

This tool helps transform a TARA report from a static document into an interactive analysis view.

Typical use cases:

- reviewing automotive threat scenarios,
- checking whether threats are mapped consistently to STRIDE,
- identifying common attack surfaces,
- generating clear diagrams for reports or presentations,
- preparing structured outputs for later extensions such as IDS rules or mitigation mapping.

---

## What this tool does not do yet

This repository does **not** currently implement:

- IDS detection rules,
- mitigation recommendation modules,
- automated risk scoring methodology,
- machine learning,
- LLM-based threat generation.

The code structure is prepared so these modules can be added later without mixing them with the current parser, mapper, and diagram generator.

---

## Project structure

```text
.
├── app.py                         # Streamlit application entry point
├── requirements.txt               # Python dependencies
├── README.md                      # Project documentation
├── LICENSE                        # Project license
├── .gitignore                     # Files ignored by Git
├── .streamlit/
│   └── config.toml                # Streamlit runtime configuration
├── data/
│   └── attack_catalog.json        # Automotive attack pattern catalog
├── examples/
│   └── sample_tara.md             # Small example TARA file for testing
├── outputs/
│   └── .gitkeep                   # Generated diagrams are stored here locally
└── tara_tool/
    ├── __init__.py
    ├── attack_mapper.py           # STRIDE and automotive attack-pattern mapping
    ├── config.py                  # Paths and Graphviz configuration
    ├── diagram_generator.py       # Graphviz diagram generation
    ├── exporters.py               # JSON, Markdown, and CSV export helpers
    ├── tara_parser.py             # Markdown TARA parser
    └── ui_helpers.py              # UI filtering and helper functions
```

---

## Requirements

- Windows, Linux, or macOS
- Python 3.14 recommended for this project environment
- Streamlit
- Graphviz Python package
- Graphviz system executable installed locally

On Windows, Graphviz is commonly installed at:

```text
C:\Program Files\Graphviz\bin
```

The app tries to add this path automatically at runtime, but it is still recommended to verify that `dot` works in PowerShell.

---

## Installation on Windows PowerShell

Clone the repository:

```powershell
git clone https://github.com/YOUR_USERNAME/YOUR_REPOSITORY_NAME.git
cd YOUR_REPOSITORY_NAME
```

Create a virtual environment:

```powershell
py -3.14 -m venv .venv
```

Activate it:

```powershell
.\.venv\Scripts\Activate.ps1
```

Upgrade pip:

```powershell
python -m pip install --upgrade pip
```

Install dependencies:

```powershell
pip install -r requirements.txt
```

Check Graphviz:

```powershell
$env:PATH += ";C:\Program Files\Graphviz\bin"
dot -V
```

Run the application:

```powershell
streamlit run app.py
```

The app will open in your browser. Upload a TARA Markdown file from the sidebar.

---

## Quick test

After starting the application, upload the included sample file:

```text
examples\sample_tara.md
```

This file is intentionally small and is only used to verify that parsing, mapping, diagrams, and exports work correctly.

---

## Expected input format

The parser expects Markdown pipe tables. A simplified threat scenario table can look like this:

```markdown
| TS ID | Related Asset ID | Cybersecurity Property Violated | Threat Scenario Description | Damage Scenario Description |
|---|---|---|---|---|
| TS-01 | A-01 | Availability | Attacker floods the CAN bus with high-priority messages | Safety-critical messages may be delayed or blocked |
```

The parser is tolerant of common header variations, but the best results are obtained when the TARA report contains recognizable sections for:

- document information,
- assets,
- threat scenarios,
- impact,
- feasibility or risk information,
- treatment decisions,
- cybersecurity goals.

If a table or section is missing, the app displays parser warnings instead of crashing.

---

## Outputs

The app can export:

- parsed analysis as JSON,
- threat summary as Markdown,
- threat tables as CSV,
- Graphviz diagrams as PNG,
- Graphviz diagrams as SVG.

Generated diagram files are written locally to:

```text
outputs/
```

The repository keeps only `outputs/.gitkeep`. Generated PNG/SVG files are ignored by Git.

---

## Architecture notes

The project is intentionally simple:

- `tara_parser.py` extracts information from Markdown.
- `attack_mapper.py` maps parsed threats to STRIDE and automotive attack patterns.
- `diagram_generator.py` builds Graphviz visualizations.
- `exporters.py` prepares downloadable outputs.
- `app.py` contains the Streamlit interface.

Future modules should be added separately. For example:

```text
tara_tool/ids_rules.py
tara_tool/mitigation_mapper.py
tara_tool/risk_extensions.py
```

This keeps the current TARA analysis workflow clean and avoids mixing IDS, mitigation, and risk methodology logic too early.

---

## Troubleshooting

### Graphviz error: `ExecutableNotFound` or `failed to execute ['dot']`

Graphviz is installed but not available on the system PATH. In PowerShell, run:

```powershell
$env:PATH += ";C:\Program Files\Graphviz\bin"
dot -V
streamlit run app.py
```

### Streamlit does not start

Check that the virtual environment is activated and dependencies are installed:

```powershell
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
streamlit run app.py
```

### No threats are extracted

Make sure your TARA file uses Markdown pipe tables and recognizable column names such as:

```text
TS ID
Related Asset ID
Cybersecurity Property Violated
Threat Scenario Description
Damage Scenario Description
```

### Internal Streamlit objects appear in the interface

This project includes `.streamlit/config.toml` with Streamlit magic disabled. Make sure this file is committed to the repository:

```text
.streamlit/config.toml
```

---

## Development guidelines

When improving the tool:

- keep the app simple and runnable on Windows,
- keep Streamlit as the UI framework,
- keep Graphviz for diagrams,
- avoid unnecessary frameworks,
- keep IDS and mitigation logic in separate future modules,
- keep mapping decisions explainable,
- prefer clear rule-based logic over hidden behavior.

---

## Contributing

Contributions are welcome.

Good first improvements include:

- adding more automotive attack patterns to `data/attack_catalog.json`,
- improving parser support for additional Markdown table formats,
- adding more diagram layout options,
- adding more example TARA files,
- improving UI filters and export options.

---

## License

This project is released under the MIT License. See [LICENSE](LICENSE) for details.
