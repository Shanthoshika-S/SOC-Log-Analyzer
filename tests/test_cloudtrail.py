
import json
import tempfile
import unittest
from pathlib import Path

from src.cloudtrail_analyzer import (
    parse_cloudtrail_event,
    analyze_cloudtrail,
    generate_cloud_report,
)


class TestCloudTrailAnalyzer(unittest.TestCase):

    def setUp(self):
        self.base_event = {
            "eventTime": "2026-12-09T03:15:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "CreateAccessKey",
            "awsRegion": "ap-southeast-1",
            "sourceIPAddress": "203.0.113.50",
            "userIdentity": {
                "type": "IAMUser",
                "userName": "admin"
            }
        }

    def analyze_events(self, events):
        with tempfile.TemporaryDirectory() as directory:
            log_file = Path(directory) / "cloudtrail.json"
            log_file.write_text(
                json.dumps({"Records": events}),
                encoding="utf-8"
            )
            return analyze_cloudtrail(log_file)

    def test_parse_cloudtrail_event(self):
        result = parse_cloudtrail_event(self.base_event)

        self.assertEqual(result["event_name"], "CreateAccessKey")
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["source_ip"], "203.0.113.50")

    def test_detect_failed_console_login(self):
        event = self.base_event.copy()
        event.update({
            "eventName": "ConsoleLogin",
            "errorCode": "Failed authentication"
        })

        results = self.analyze_events([event])

        self.assertEqual(len(results["alerts"]), 1)
        self.assertEqual(results["alerts"][0]["severity"], "MEDIUM")

    def test_successful_console_login_no_alert(self):
        event = self.base_event.copy()
        event["eventName"] = "ConsoleLogin"

        results = self.analyze_events([event])

        self.assertEqual(len(results["alerts"]), 0)

    def test_detect_iam_access_key_creation(self):
        results = self.analyze_events([self.base_event])

        self.assertEqual(len(results["alerts"]), 1)
        self.assertEqual(results["alerts"][0]["severity"], "HIGH")

    def test_detect_cloudtrail_stop_logging(self):
        event = self.base_event.copy()
        event["eventName"] = "StopLogging"

        results = self.analyze_events([event])

        self.assertEqual(len(results["alerts"]), 1)
        self.assertEqual(results["alerts"][0]["severity"], "CRITICAL")

    def test_process_multiple_events(self):
        results = self.analyze_events([
            self.base_event,
            self.base_event,
            self.base_event
        ])

        self.assertEqual(results["processed_events"], 3)

    def test_generate_cloud_report(self):
        results = self.analyze_events([self.base_event])

        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "report.md"

            generate_cloud_report(results, report)

            self.assertTrue(report.exists())
            self.assertIn(
                "AWS CloudTrail Security Report",
                report.read_text(encoding="utf-8")
            )


if __name__ == "__main__":
    unittest.main()
