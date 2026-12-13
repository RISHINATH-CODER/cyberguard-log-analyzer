# CyberGuard – Security Log Analyzer

CyberGuard is a lightweight defensive Python application with a local web dashboard. It parses log files, highlights repeated failed-login events and selected suspicious patterns, and exports readable reports.

> **Scope and safety:** CyberGuard is intended for defensive log review using logs you own or are authorized to analyze. It does not monitor devices, access accounts, or perform network actions. The included log file is synthetic sample data.

## Features

- Parse ISO-8601 timestamped log entries.
- Detect repeated failed-login events grouped by source IP and username.
- Flag selected security-related keywords for analyst review.
- Produce a terminal summary.
- Export findings as JSON and CSV.
- Track unparsed lines so input-quality issues are visible.
- Include automated tests and a GitHub Actions workflow.

## Requirements

## Launch the dashboard (recommended)

On Windows, double-click `launch_cyberguard.bat`. It creates a local virtual environment, installs the dashboard dependencies, and starts the dashboard in your browser. The first launch requires an internet connection to install packages. Python 3.10 or newer must be installed.

The dashboard lets you upload a `.log` or `.txt` file, adjust the failed-login threshold, inspect charts and findings, and download JSON/CSV reports. Analysis runs locally on your computer.


- Python 3.10 or newer (tested with Python 3.12+).
- No runtime third-party dependencies.
- `pytest` is used for development tests.

## Quick start (Windows PowerShell)

```powershell
py -3 --version
py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python main.py --input sample_logs/sample.log --format both
```

If PowerShell blocks activation, run the tool without activating the environment:

```powershell
py -3 -m pip install -r requirements-dev.txt
py -3 main.py --input sample_logs/sample.log --format both
```

## Quick start (macOS/Linux)

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python main.py --input sample_logs/sample.log --format both
```

## Example commands

Print findings only:

```bash
python main.py --input sample_logs/sample.log
```

Create JSON and CSV reports in `reports/`:

```bash
python main.py --input sample_logs/sample.log --format both
```

Choose a custom output directory and failed-login threshold:

```bash
python main.py --input path/to/your.log --output-dir reports --threshold 4 --format both
```

Use only logs you own or have permission to review. CyberGuard reads the file you explicitly provide; it does not collect logs automatically.

## Input format

Each supported line uses this format:

```text
2026-12-13T09:15:00Z level=WARNING event=login_failed user=alex src_ip=192.0.2.10 message="Invalid password"
```

Recognized fields:
- Timestamp at the start (ISO-8601).
- `level=...`
- `event=...`
- Optional `user=...`
- Optional `src_ip=...`
- Optional `message="..."`

The parser also accepts unstructured lines containing a timestamp; keyword detection is applied to the full line. Lines that cannot be parsed are counted as unparsed rather than silently discarded.

## Detection logic

1. **Repeated failed logins:** groups `login_failed` events by source IP and username. A finding is created when the number of matching events reaches `--threshold`.
2. **Suspicious keyword review:** flags events containing configured terms such as `privilege_escalation`, `malware_detected`, `account_locked`, or `suspicious_process`. These are indicators for human review, not proof of compromise.

The tool does not assign a definitive risk score and does not claim that a flagged event is malicious.

## Project structure

```text
cyberguard-log-analyzer/
├── .github/workflows/tests.yml
├── .gitignore
├── LICENSE
├── README.md
├── app.py                      # Streamlit graphical dashboard
├── launch_cyberguard.bat        # Double-click launcher for Windows
├── main.py                      # Optional CLI entry point
├── log_parser.py
├── detector.py
├── report_generator.py
├── requirements-dev.txt
├── requirements.txt
├── requirements.txt
├── sample_logs/sample.log
├── reports/.gitkeep
└── tests/test_detector.py
```

## Run tests

```bash
python -m pytest
```

## Limitations and future improvements

- The input format is intentionally simple and is not a universal parser for every operating-system log format.
- Detection rules are basic and may produce false positives or miss events.
- Timestamps are grouped as supplied; the current version does not correlate events across time zones.
- Future improvements could include configurable rules, support for additional log formats, richer test fixtures, and HTML reports.

## License

MIT. See [LICENSE](LICENSE).
