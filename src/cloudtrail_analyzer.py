
import json
from pathlib import Path
from collections import Counter


SUSPICIOUS_EVENTS = {
    "ConsoleLogin": "AWS console authentication activity",
    "CreateAccessKey": "New AWS access key created",
    "CreateLoginProfile": "New IAM console login profile created",
    "AttachUserPolicy": "IAM user policy modified",
    "AttachRolePolicy": "IAM role policy modified",
    "PutUserPolicy": "IAM user permissions modified",
    "PutRolePolicy": "IAM role permissions modified",
    "AuthorizeSecurityGroupIngress": "Security group ingress rule modified",
    "StopLogging": "CloudTrail logging stopped",
    "DeleteTrail": "CloudTrail trail deleted",
}


def parse_cloudtrail_event(event):
    """Extract useful fields from a CloudTrail event."""

    user_identity = event.get("userIdentity", {})
    source_ip = event.get("sourceIPAddress", "Unknown")

    return {
        "timestamp": event.get("eventTime", "Unknown"),
        "event_name": event.get("eventName", "Unknown"),
        "username": (
            user_identity.get("userName")
            or user_identity.get("principalId", "Unknown")
        ),
        "source_ip": source_ip,
        "service": event.get("eventSource", "Unknown"),
        "region": event.get("awsRegion", "Unknown"),
        "error_code": event.get("errorCode"),
        "description": SUSPICIOUS_EVENTS.get(
            event.get("eventName"),
            "General AWS activity"
        ),
    }


def analyze_cloudtrail(log_file):
    """Analyze AWS CloudTrail JSON events."""

    try:
        with Path(log_file).open("r", encoding="utf-8") as file:
            data = json.load(file)

    except (OSError, json.JSONDecodeError) as error:
        print(f"[ERROR] Unable to read CloudTrail file: {error}")
        return None

    events = data.get("Records", [])

    results = {
        "processed_events": 0,
        "event_counts": Counter(),
        "alerts": [],
        "events": [],
    }

    for raw_event in events:

        event = parse_cloudtrail_event(raw_event)

        results["processed_events"] += 1
        results["event_counts"][event["event_name"]] += 1
        results["events"].append(event)

        event_name = event["event_name"]
        error_code = event["error_code"]


        if event_name == "ConsoleLogin" and error_code:
            results["alerts"].append({
                "severity": "MEDIUM",
                "event": event_name,
                "username": event["username"],
                "source_ip": event["source_ip"],
                "description": "Failed AWS console login",
            })

        elif event_name in SUSPICIOUS_EVENTS and event_name != "ConsoleLogin":
            severity = (
                "CRITICAL"
                if event_name in {"StopLogging", "DeleteTrail"}
                else "HIGH"
            )

            results["alerts"].append({
                "severity": severity,
                "event": event_name,
                "username": event["username"],
                "source_ip": event["source_ip"],
                "description": event["description"],
            })


    return results


def generate_cloud_report(results, report_file):
    """Generate a CloudTrail security investigation report."""

    if results is None:
        return

    report = [
        "# AWS CloudTrail Security Report",
        "",
        "## Summary",
        f"- Events processed: {results['processed_events']}",
        f"- Security alerts: {len(results['alerts'])}",
        "",
        "## Event Distribution",
        "",
    ]

    for name, count in results["event_counts"].items():
        report.append(f"- {name}: {count}")

    report.extend(["", "## Security Alerts", ""])

    if results["alerts"]:
        for alert in results["alerts"]:
            report.extend([
                f"### {alert['severity']}: {alert['event']}",
                f"- Description: {alert['description']}",
                f"- User: {alert['username']}",
                f"- Source IP: {alert['source_ip']}",
                "",
            ])
    else:
        report.append("- No suspicious activity detected.")

    report.extend([
        "",
        "## Investigation Recommendations",
        "",
        "- Verify the identity responsible for the activity.",
        "- Review related CloudTrail events.",
        "- Investigate unfamiliar source IP addresses.",
        "- Review IAM permissions and access changes.",
        "- Verify that CloudTrail logging remains enabled.",
        "",
        "## Disclaimer",
        "",
        "Automated alerts require analyst verification.",
        "Sample events may be synthetic and do not represent",
        "real AWS production activity.",
    ])

    report_path = Path(report_file)
    report_path.parent.mkdir(parents=True, exist_ok=True)

    report_path.write_text(
        "\n".join(report),
        encoding="utf-8"
    )

    print(f"[+] CloudTrail report saved to: {report_path}")
