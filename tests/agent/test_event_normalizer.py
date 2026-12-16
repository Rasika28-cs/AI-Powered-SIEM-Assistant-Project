
import unittest

from agent.parsers.event_normalizer import (
    normalize_event,
    normalize_events
)


class TestEventNormalizer(unittest.TestCase):

    def test_successful_login(self):
        event = {
            "event_id": 4624,
            "timestamp": "2026-12-16T10:30:00+00:00",
            "target_user": "admin",
            "source_ip": "192.168.1.10",
            "computer": "TEST-PC",
            "event_data": {}
        }

        result = normalize_event(event)

        self.assertEqual(result["event_type"], "successful_login")
        self.assertEqual(result["username"], "admin")

    def test_failed_login(self):
        event = {
            "event_id": 4625,
            "timestamp": "2026-12-16T10:35:00+00:00",
            "target_user": "unknown_user",
            "source_ip": "10.0.0.5",
            "computer": "TEST-PC",
            "event_data": {}
        }

        result = normalize_event(event)

        self.assertEqual(result["event_type"], "failed_login")
        self.assertEqual(result["event_category"], "authentication")

    def test_unknown_event(self):
        event = {
            "event_id": 4688,
            "timestamp": "2026-12-16T10:40:00+00:00",
            "target_user": "admin",
            "event_data": {}
        }

        result = normalize_event(event)

        self.assertEqual(result["event_type"], "unknown")
        self.assertEqual(result["event_category"], "unknown")

    def test_missing_username(self):
        event = {
            "event_id": 4624,
            "timestamp": "2026-12-16T10:30:00+00:00",
            "source_ip": "192.168.1.10",
            "event_data": {}
        }

        result = normalize_event(event)

        self.assertIsNone(result["username"])
        self.assertEqual(result["parsing_status"], "incomplete")

    def test_extract_username_from_event_data(self):
        event = {
            "event_id": 4624,
            "timestamp": "2026-12-16T10:30:00+00:00",
            "target_user": "-",
            "event_data": {
                "TargetUserName": "admin"
            }
        }

        result = normalize_event(event)

        self.assertEqual(result["username"], "admin")

    def test_missing_source_ip(self):
        event = {
            "event_id": 4625,
            "timestamp": "2026-12-16T10:35:00+00:00",
            "target_user": "admin",
            "source_ip": "-",
            "event_data": {}
        }

        result = normalize_event(event)

        self.assertIsNone(result["source_ip"])

    def test_invalid_timestamp(self):
        event = {
            "event_id": 4624,
            "timestamp": "invalid_timestamp",
            "target_user": "admin",
            "event_data": {}
        }

        result = normalize_event(event)

        self.assertIsNone(result["timestamp"])
        self.assertEqual(result["parsing_status"], "incomplete")

    def test_malformed_event_is_skipped(self):
        events = [
            {
                "event_id": 4624,
                "timestamp": "2026-12-16T10:30:00+00:00",
                "target_user": "admin",
                "event_data": {}
            },
            "malformed_event",
            None
        ]

        result = normalize_events(events)

        self.assertEqual(len(result["events"]), 1)
        self.assertEqual(len(result["errors"]), 2)


if __name__ == "__main__":
    unittest.main()

