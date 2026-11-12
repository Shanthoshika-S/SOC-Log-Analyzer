# SOC Log Analyzer

A Python-based Security Operations Center (SOC) tool that analyzes Linux SSH authentication logs, identifies repeated failed login attempts, and generates Markdown security incident reports.

## Project Overview

The SOC Log Analyzer helps identify potentially suspicious authentication activity by examining SSH log entries.

It extracts authentication events, counts failed login attempts by source IP address, identifies targeted usernames, and generates security alerts when a configurable threshold is reached.

This project was developed as an individual cybersecurity portfolio project to practise Python programming, log analysis, and basic security monitoring concepts.

## Features

- Parse Linux SSH authentication log entries.
- Identify successful and failed login attempts.
- Count failed login attempts by source IP address.
- Identify usernames targeted by suspicious IP addresses.
- Record first and last observed failed-login timestamps.
- Detect repeated failed login attempts using a configurable threshold.
- Generate automated Markdown incident reports.
- Accept custom log file and report file paths.
- Validate command-line input.
- Include automated unit tests using Python's `unittest` framework.

## Technologies Used

- Python 3
- Regular Expressions
- Linux SSH Authentication Logs
- Python `argparse`
- Python `unittest`
- Markdown
- Ubuntu 24.04 on WSL2

## Project Structure

```text
SOC-Log-Analyzer/
├── logs/
│   └── sample_auth.log
├── src/
│   └── log_analyzer.py
├── reports/
│   ├── incident_report.md
│   └── test_report.md
├── tests/
│   └── test_analyzer.py
└── README.md
```
## Installation and Usage

### 1. Clone the repository

```bash
git clone https://github.com/Shanthoshika-S/SOC-Log-Analyzer.git
cd SOC-Log-Analyzer
```

### 2. Run the analyzer

```bash
python3 src/log_analyzer.py
```

### 3. Configure the detection threshold

The default threshold is 3 failed attempts from the same IP address.

```bash
python3 src/log_analyzer.py --threshold 5
```

### 4. Specify a custom log file

```bash
python3 src/log_analyzer.py --log-file logs/sample_auth.log
```

### 5. Specify a custom report location

```bash
python3 src/log_analyzer.py --report-file reports/custom_report.md
```

### 6. View available options

```bash
python3 src/log_analyzer.py --help
```

## Example Results

Using the included synthetic authentication log:

| Metric | Result |
|---|---:|
| Processed events | 10 |
| Failed logins | 7 |
| Successful logins | 3 |
| Detection threshold | 3 |
| Suspicious source IPs | 2 |

Example alerts:

```text
[HIGH] Possible brute-force activity from 203.0.113.50 (4 failed attempts)
[HIGH] Possible brute-force activity from 198.51.100.25 (3 failed attempts)
```

The generated incident report includes suspicious IP addresses, targeted usernames, observed timestamps, security alerts, and recommended actions.

## Running Tests

Run the automated unit tests:

```bash
python3 -m unittest discover -s tests -v
```

The test suite currently covers:

- Failed login parsing.
- Successful login parsing.
- Invalid log entries.
- Detection threshold behaviour.
- No-alert behaviour below the threshold.
- Missing log file handling.

## Detection Limitations

- Detection currently counts failed attempts across the entire input log file; it does not yet use a time-based detection window.
- Repeated failed logins are indicators of potentially suspicious activity, not proof of a brute-force attack.
- The included sample log data is synthetic and is intended for educational testing.
- The tool currently focuses on Linux SSH authentication events.

## Future Improvements

- Add time-window-based brute-force detection.
- Add IP address validation.
- Support additional authentication log formats.
- Add visual security analytics and dashboards.
- Integrate with a SIEM platform.
- Improve alert severity and detection rules.

## Disclaimer

This project is intended for educational and defensive cybersecurity purposes. Only analyze log files that you own or are authorized to examine.
