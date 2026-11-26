import json
import unittest
from pathlib import Path
from sentinel_lab.engine import bucket, detect, load_events, summary, timestamp, RULES


class DetectionReplayTests(unittest.TestCase):
    def setUp(self):
        self.path = Path(__file__).resolve().parents[1] / "data" / "synthetic_events.jsonl"
        self.events = load_events(self.path)

    def test_fixture_exercises_all_six_rules(self):
        result = summary(self.events)
        self.assertEqual(result["rules_exercised"], sorted(RULES))
        self.assertEqual(result["findings_total"], 6)
        self.assertEqual(result["source"], "SYNTHETIC EVENT REPLAY ONLY")

    def test_below_threshold_not_alerted(self):
        failing = [e for e in self.events if e["table"] == "SigninLogs"][:4]
        self.assertFalse(any(a["rule_id"] == "SENT-001" for a in detect(failing)))

    def test_burst_is_bucketed_by_ip(self):
        events = [e for e in self.events if e["table"] == "SigninLogs"]
        alerts = [a for a in detect(events) if a["rule_id"] == "SENT-001"]
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["evidence"]["failures"], 5)

    def test_non_encoded_powershell_not_detected(self):
        event = {"table": "DeviceProcessEvents", "ts": "2026-11-20T09:01:00Z", "FileName": "powershell.exe", "ProcessCommandLine": "powershell.exe -NoProfile Get-Date"}
        self.assertEqual(detect([event]), [])

    def test_failed_cloud_role_operation_not_detected(self):
        event = {"table": "AuditLogs", "ts": "2026-11-20T09:02:00Z", "OperationName": "Add member to role", "Result": "failure"}
        self.assertEqual(detect([event]), [])

    def test_registry_wrong_location_not_detected(self):
        event = {"table": "DeviceRegistryEvents", "ts": "2026-11-20T09:02:00Z", "RegistryKey": r"HKEY_CURRENT_USER\Software\Example", "ActionType": "RegistryValueSet"}
        self.assertEqual(detect([event]), [])

    def test_port_sweep_needs_distinct_ports(self):
        events = [{"table": "CommonSecurityLog", "ts": "2026-11-20T09:01:00Z", "SourceIP": "198.51.100.30", "DestinationIP": "192.0.2.5", "DestinationPort": 443} for _ in range(18)]
        self.assertEqual(detect(events), [])

    def test_bad_timestamp_rejected(self):
        with self.assertRaises(ValueError):
            timestamp("2026-11-20T09:00:00")

    def test_bucket(self):
        self.assertEqual(bucket("2026-11-20T09:14:33Z", 15), "2026-11-20T09:00:00+00:00")

    def test_missing_event_fields_rejected(self):
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "x.jsonl"
            p.write_text('{"table":"SigninLogs"}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_events(p)

if __name__ == "__main__":
    unittest.main()
