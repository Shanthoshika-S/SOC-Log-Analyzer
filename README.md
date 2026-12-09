# SOC Log Analyzer

A Python-based Security Operations Center (SOC) tool that analyzes Linux SSH authentication logs and AWS CloudTrail events to identify potentially suspicious security activity and generate Markdown security reports.

## Project Overview

SOC Log Analyzer is a cybersecurity portfolio project designed to practise security log analysis, threat detection, and incident reporting.

The tool supports two types of security log analysis:

1. **Linux SSH Authentication Analysis** – Identifies repeated failed login attempts, potential brute-force activity, and suspicious source IP addresses.
2. **AWS CloudTrail Analysis** – Examines AWS API activity and identifies selected security-relevant events, including failed console logins, IAM changes, access key creation, security group ingress modifications, and CloudTrail logging changes.

The project demonstrates basic SOC investigation workflows, including log parsing, event analysis, alert generation, severity classification, and security reporting.

## Features

### Linux SSH Log Analysis

- Parse Linux SSH authentication log entries.
- Identify successful and failed login attempts.
- Count failed login attempts by source IP address.
- Identify usernames targeted by suspicious IP addresses.
- Record first and last observed failed-login timestamps.
- Detect repeated failed login attempts using a configurable threshold.
- Generate automated Markdown incident reports.
- Accept custom log file and report file paths.
- Validate command-line input.

### AWS CloudTrail Analysis

- Parse AWS CloudTrail JSON event records.
- Extract event names, timestamps, usernames, source IP addresses, regions, and services.
- Identify failed AWS console login attempts.
- Detect selected IAM security events, including access key creation and policy attachment.
- Identify security group ingress rule modifications.
- Detect CloudTrail logging being stopped or deleted.
- Assign alert severity levels: MEDIUM, HIGH, and CRITICAL.
- Generate automated Markdown security reports.
- Provide investigation recommendations for detected events.

## Technologies Used

- Python 3
- JSON
- Regular Expressions
- Linux SSH Authentication Logs
- AWS CloudTrail Event Format
- Python argparse
- Python unittest
- Markdown
- Ubuntu 24.04 on WSL2

## Project Structure

```text
SOC-Log-Analyzer/
├── logs/
│   ├── sample_auth.log
│   └── cloudtrail/
│       └── sample_cloudtrail.json
├── src/
│   ├── log_analyzer.py
│   └── cloudtrail_analyzer.py
├── reports/
│   ├── incident_report.md
│   ├── test_report.md
│   └── cloudtrail_report.md
├── tests/
│   ├── test_analyzer.py
│   └── test_cloudtrail.py
└── README.md
```

## Installation and Usage

### 1. Clone the repository

```bash
git clone https://github.com/Shanthoshika-S/SOC-Log-Analyzer.git
cd SOC-Log-Analyzer
```

### 2. Linux SSH Log Analysis

Run the Linux SSH analyzer:

```bash
python3 src/log_analyzer.py
```

Configure the detection threshold:

```bash
python3 src/log_analyzer.py --threshold 5
```

Specify a custom log file:

```bash
python3 src/log_analyzer.py --log-file logs/sample_auth.log
```

Specify a custom report location:

```bash
python3 src/log_analyzer.py --report-file reports/custom_report.md
```

View available options:

```bash
python3 src/log_analyzer.py --help
```

### 3. AWS CloudTrail Analysis

Run the CloudTrail analyzer using the included sample events:

```bash
python3 -c "from src.cloudtrail_analyzer import analyze_cloudtrail, generate_cloud_report; r = analyze_cloudtrail('logs/cloudtrail/sample_cloudtrail.json'); print('Events:', r['processed_events']); print('Alerts:', len(r['alerts'])); generate_cloud_report(r, 'reports/cloudtrail_report.md')"
```

The analyzer processes CloudTrail JSON records and generates a Markdown security report.

## Example Results

### Linux SSH Analysis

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

### AWS CloudTrail Analysis

Using the included synthetic CloudTrail JSON records:

| Metric | Result |
|---|---:|
| Events processed | 5 |
| Security alerts generated | 5 |
| Failed console login alerts | 1 |
| IAM access key creation alerts | 1 |
| IAM policy modification alerts | 1 |
| Security group ingress modification alerts | 1 |
| CloudTrail logging alerts | 1 |

Example alert classifications:

```text
[MEDIUM] Failed AWS console login
[HIGH] New AWS access key created
[HIGH] IAM user policy modified
[HIGH] Security group ingress rule modified
[CRITICAL] CloudTrail logging stopped
```

These alerts identify events that may require further investigation; they do not independently prove malicious activity.

## Running Tests

Run all automated unit tests:

```bash
python3 -m unittest discover -s tests -v
```

The current test suite contains **13 automated tests** covering:

- Failed and successful SSH login parsing.
- Invalid log entries.
- Brute-force detection thresholds.
- Missing log file handling.
- CloudTrail event parsing.
- Failed AWS console login detection.
- Successful console login handling.
- IAM access key creation detection.
- CloudTrail logging modification detection.
- Multiple CloudTrail event processing.
- CloudTrail report generation.

**Latest test result: 13 tests passed.**

## Detection Limitations

- Linux SSH detection currently counts failed attempts across the entire input log file rather than using a time-based detection window.
- CloudTrail detection currently relies on selected event names and error information; it does not perform full contextual analysis of every AWS event.
- Security alerts are indicators for investigation, not proof of compromise.
- The included Linux and CloudTrail sample records are synthetic and do not represent live production activity.
- The project does not currently connect to a live AWS account or a production SIEM platform.

## Future Improvements

- Add time-window-based brute-force detection.
- Improve CloudTrail detection using request parameters and event context.
- Add IP address validation and reputation checks.
- Support additional authentication and cloud audit log formats.
- Add visual security analytics and dashboards.
- Integrate with a SIEM platform.
- Add real AWS CloudTrail log ingestion.

## Disclaimer

This project is intended for educational and defensive cybersecurity purposes. Only analyze log files that you own or are authorized to examine. Synthetic sample events are used for testing and demonstration.
