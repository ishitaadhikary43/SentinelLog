import unittest
from sentinellog.analyzer import analyze_lines, parse_line

class AnalyzerTests(unittest.TestCase):
    def test_parse_valid_line(self):
        line = "2026-12-24T10:00:00Z 192.0.2.10 LOGIN_FAILED user=alice"
        self.assertEqual(parse_line(line)["event"], "LOGIN_FAILED")

    def test_invalid_line_ignored_and_counted(self):
        report = analyze_lines(["not a valid event"])
        self.assertEqual(report["summary"]["invalid_lines"], 1)
        self.assertEqual(report["summary"]["total_events"], 0)

    def test_repeated_failures_alert(self):
        lines = [f"2026-12-24T10:0{i}:00Z 192.0.2.10 LOGIN_FAILED user=alice" for i in range(5)]
        report = analyze_lines(lines, threshold=5)
        self.assertTrue(any(f["rule"] == "AUTH-001" for f in report["findings"]))

    def test_privileged_event_alert(self):
        report = analyze_lines(["2026-12-24T10:00:00Z 192.0.2.20 SUDO user=bob detail=apt"])
        self.assertTrue(any(f["rule"] == "PRIV-001" for f in report["findings"]))

    def test_success_after_failures(self):
        lines = [
            "2026-12-24T10:00:00Z 192.0.2.30 LOGIN_FAILED user=carol",
            "2026-12-24T10:01:00Z 192.0.2.30 LOGIN_SUCCESS user=carol"
        ]
        report = analyze_lines(lines)
        self.assertTrue(any(f["rule"] == "AUTH-002" for f in report["findings"]))

if __name__ == "__main__":
    unittest.main()
