import tempfile
import unittest
from pathlib import Path

from src.log_analyzer import parse_log_line, analyze_logs, generate_report


class TestSOCLogAnalyzer(unittest.TestCase):

    def test_parse_failed_login(self):
        line = (
            "Nov 12 09:02:15 server sshd[1201]: "
            "Failed password for invalid user admin "
            "from 203.0.113.50 port 51235 ssh2"
        )

        result = parse_log_line(line)

        self.assertEqual(result["event"], "failed")
        self.assertEqual(result["username"], "admin")
        self.assertEqual(result["ip"], "203.0.113.50")

    def test_parse_successful_login(self):
        line = (
            "Nov 12 09:00:12 server sshd[1201]: "
            "Accepted password for alice "
            "from 192.168.1.10 port 51234 ssh2"
        )

        result = parse_log_line(line)

        self.assertEqual(result["event"], "success")
        self.assertEqual(result["username"], "alice")

    def test_ignore_invalid_log_line(self):
        result = parse_log_line("This is not a valid SSH log")

        self.assertIsNone(result)

    def test_detect_brute_force_threshold(self):
        log = (
            "Nov 12 09:02:15 server sshd[1201]: "
            "Failed password for admin from 203.0.113.50 port 51235 ssh2\n"
        ) * 3

        with tempfile.TemporaryDirectory() as directory:
            log_file = Path(directory) / "test.log"
            log_file.write_text(log, encoding="utf-8")

            results = analyze_logs(log_file)

        self.assertEqual(results["failed_logins"], 3)
        self.assertEqual(len(results["alerts"]), 1)

    def test_no_alert_below_threshold(self):
        log = (
            "Nov 12 09:02:15 server sshd[1201]: "
            "Failed password for alice from 203.0.113.50 port 51235 ssh2\n"
        )

        with tempfile.TemporaryDirectory() as directory:
            log_file = Path(directory) / "test.log"
            log_file.write_text(log, encoding="utf-8")

            results = analyze_logs(log_file)

        self.assertEqual(len(results["alerts"]), 0)

    def test_missing_log_file(self):
        results = analyze_logs("missing_test_file.log")

        self.assertIsNone(results)


if __name__ == "__main__":
    unittest.main()
