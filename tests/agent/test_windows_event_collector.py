
import json
import unittest
from pathlib import Path

from agent.collectors.windows_event_collector import (
    WindowsEventCollector,
    WindowsEventCollectorError
)


class TestWindowsEventCollector(unittest.TestCase):

    def setUp(self):
        self.collector = WindowsEventCollector()

        sample_path = (
            Path(__file__).parent / "sample_security_events.json"
        )

        with open(sample_path, "r", encoding="utf-8") as file:
            self.sample_events = json.load(file)

    def test_successful_logon(self):
        sample = self.sample_events[0]

        event = self.collector.parse_event(sample["xml"])

        self.assertEqual(event["event_id"], 4624)
        self.assertEqual(event["event_type"], "Successful Logon")
        self.assertEqual(event["target_user"], "SYSTEM")
        self.assertEqual(event["logon_type"], 5)

    def test_failed_logon(self):
        sample = self.sample_events[1]

        event = self.collector.parse_event(sample["xml"])

        self.assertEqual(event["event_id"], 4625)
        self.assertEqual(event["event_type"], "Failed Logon")
        self.assertEqual(event["target_user"], "testuser")
        self.assertEqual(event["logon_type"], 2)
        self.assertEqual(event["source_ip"], "127.0.0.1")

    def test_event_timestamp(self):
        event = self.collector.parse_event(
            self.sample_events[0]["xml"]
        )

        self.assertEqual(
            event["timestamp"],
            "2026-12-15T11:49:05.000Z"
        )

    def test_invalid_xml(self):
        with self.assertRaises(WindowsEventCollectorError):
            self.collector.parse_event("<Invalid XML")

    def test_missing_event_id(self):
        invalid_xml = """
        <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
            <System>
                <Provider Name="Test"/>
                <Computer>TEST-PC</Computer>
            </System>
        </Event>
        """

        with self.assertRaises(WindowsEventCollectorError):
            self.collector.parse_event(invalid_xml)


if __name__ == "__main__":
    unittest.main()
