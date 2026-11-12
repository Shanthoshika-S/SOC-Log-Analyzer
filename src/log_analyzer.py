
import re
import argparse
from collections import Counter, defaultdict
from pathlib import Path

LOG_FILE = Path("logs/sample_auth.log")
REPORT_FILE = Path("reports/incident_report.md")

FAILED_LOGIN_THRESHOLD = 3

LOG_PATTERN = re.compile(
    r"^(\w+\s+\d+\s+\d+:\d+:\d+).*?"
    r"sshd\[\d+\]: "
    r"(Failed password for (?:invalid user )?|Accepted password for )"
    r"(\S+) from (\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_log_line(line):
    """Extract authentication event details from a log line."""
    match = LOG_PATTERN.search(line)

    if not match:
        return None

    timestamp, event_type, username, ip = match.groups()

    return {
        "timestamp": timestamp,
        "event": "failed" if event_type.startswith("Failed") else "success",
        "username": username,
        "ip": ip,
    }


def analyze_logs(log_file=LOG_FILE, threshold=FAILED_LOGIN_THRESHOLD):
    """Analyze authentication logs and return security findings."""
    failed_attempts = Counter()
    targeted_users = defaultdict(set)
    first_seen = {}
    last_seen = {}

    successful_logins = 0
    failed_logins = 0
    processed_events = 0

    try:
        with Path(log_file).open("r", encoding="utf-8") as file:
            for line in file:
                event = parse_log_line(line)

                if event is None:
                    continue

                processed_events += 1
                ip = event["ip"]

                if event["event"] == "failed":
                    failed_logins += 1
                    failed_attempts[ip] += 1
                    targeted_users[ip].add(event["username"])

                    first_seen.setdefault(ip, event["timestamp"])
                    last_seen[ip] = event["timestamp"]
                else:
                    successful_logins += 1

    except OSError as error:
        print(f"[ERROR] Unable to read log file: {error}")
        return None

    alerts = []

    for ip, count in failed_attempts.items():
        if count >= threshold:
            alerts.append({
                "ip": ip,
                "count": count,
                "severity": "HIGH",
                "description": "Possible brute-force activity",
            })

    return {
        "processed_events": processed_events,
        "failed_logins": failed_logins,
        "successful_logins": successful_logins,
        "failed_attempts": failed_attempts,
        "targeted_users": targeted_users,
        "first_seen": first_seen,
        "last_seen": last_seen,
        "alerts": alerts,
    }


def generate_report(
    results,
    report_file=REPORT_FILE,
    threshold=FAILED_LOGIN_THRESHOLD
):
    """Generate a Markdown incident report."""
    if results is None:
        return

    report = [
        "# SOC Security Incident Report",
        "",
        "## Summary",
        f"- Events processed: {results['processed_events']}",
        f"- Failed logins: {results['failed_logins']}",
        f"- Successful logins: {results['successful_logins']}",
        f"- Detection threshold: {threshold}",
        "",
        "## Suspicious IP Addresses",
        "",
    ]

    for ip, count in results["failed_attempts"].items():
        assessment = (
            "Potential brute-force activity"
            if count >= threshold else "Below alert threshold"
        )

        report.extend([
            f"### {ip}",
            f"- Failed attempts: {count}",
            f"- Targeted usernames: {', '.join(sorted(results['targeted_users'][ip]))}",
            f"- First observed: {results['first_seen'][ip]}",
            f"- Last observed: {results['last_seen'][ip]}",
            f"- Assessment: {assessment}",
            "",
        ])

    report.extend(["## Security Alerts", ""])

    if results["alerts"]:
        for alert in results["alerts"]:
            report.append(
                f"- **{alert['severity']}:** "
                f"{alert['description']} from {alert['ip']} "
                f"({alert['count']} failed attempts)"
            )
    else:
        report.append("- No suspicious login activity detected.")

    report.extend([
        "",
        "## Recommended Actions",
        "",
        "- Investigate suspicious source IP addresses.",
        "- Review authentication activity for targeted accounts.",
        "- Check whether suspicious login attempts succeeded.",
        "- Consider rate limiting and account protection controls.",
        "",
        "## Important Note",
        "",
        "Automated alerts are indicators, not proof of an attack.",
        "The supplied sample logs are synthetic.",
    ])

    try:
        report_file = Path(report_file)
        report_file.parent.mkdir(parents=True, exist_ok=True)
        report_file.write_text("\n".join(report), encoding="utf-8")
        print(f"[+] Incident report saved to: {report_file}")

    except OSError as error:
        print(f"[ERROR] Unable to write report: {error}")


def main():
    parser = argparse.ArgumentParser(
        description="Analyze Linux SSH authentication logs for suspicious activity."
    )

    parser.add_argument(
        "--log-file",
        default=str(LOG_FILE),
        help="Path to the authentication log file."
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=FAILED_LOGIN_THRESHOLD,
        help="Minimum failed attempts from one IP to trigger an alert."
    )

    parser.add_argument(
        "--report-file",
        default=str(REPORT_FILE),
        help="Path where the Markdown incident report will be saved."
    )

    args = parser.parse_args()

    if args.threshold < 1:
        parser.error("--threshold must be at least 1")

    results = analyze_logs(args.log_file, args.threshold)

    if results is None:
        return

    print("\n===== SOC LOG ANALYZER =====")
    print(f"Processed events: {results['processed_events']}")
    print(f"Failed logins: {results['failed_logins']}")
    print(f"Successful logins: {results['successful_logins']}")

    print("\n===== SECURITY ALERTS =====")

    if results["alerts"]:
        for alert in results["alerts"]:
            print(
                f"[{alert['severity']}] {alert['description']} "
                f"from {alert['ip']} ({alert['count']} failed attempts)"
            )
    else:
        print("No suspicious login activity detected.")

    generate_report(results, args.report_file, args.threshold)


if __name__ == "__main__":
    main()
