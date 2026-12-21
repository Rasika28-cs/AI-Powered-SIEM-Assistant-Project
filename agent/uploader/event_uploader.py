
"""
Batch event uploader for the AI SIEM Agent.

Adapts normalized events to Backend Event Contract v1.0.
"""

from datetime import datetime, timezone

import requests

from agent.config import EVENT_BATCH_URL, API_TIMEOUT
from agent.device_info import get_device_info
from agent.uploader.api_client import get_stored_device_token


def convert_to_integer(value):
    """Convert a value to integer or return None."""

    if value in (None, ""):
        return None

    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def convert_to_utc(timestamp):
    """Convert a timezone-aware timestamp to UTC ISO format."""

    if not isinstance(timestamp, str) or not timestamp.strip():
        return None

    try:
        parsed = datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )

        # Do not assume a timezone for naive timestamps.
        if parsed.tzinfo is None:
            return None

        return (
            parsed.astimezone(timezone.utc)
            .isoformat()
            .replace("+00:00", "Z")
        )

    except ValueError:
        return None


def adapt_event(event, source_os):
    """Convert one normalized event to Backend Contract v1.0."""

    status_mapping = {
        "complete": "success",
        "incomplete": "partial",
        "success": "success",
        "partial": "partial",
        "failed": "failed",
    }

    return {
        "event_uid": event.get("event_uid"),
        "schema_version": event.get("schema_version"),
        "device_id": event.get("device_id"),

        "event_id": convert_to_integer(
            event.get("event_id")
        ),

        "event_type": event.get("event_type"),
        "event_category": event.get("event_category"),

        "timestamp": convert_to_utc(
            event.get("timestamp")
        ),

        "username": event.get("username"),
        "source_ip": event.get("source_ip"),
        "computer": event.get("computer"),
        "provider": event.get("provider"),
        "source_os": source_os,

        "logon_type": convert_to_integer(
            event.get("logon_type")
        ),

        "raw_event_data": event.get("raw_event_data", {}),

        "parsing_status": status_mapping.get(
            event.get("parsing_status"),
            "failed"
        ),

        "parsing_warnings": event.get(
            "parsing_warnings", []
        ),
    }


def upload_events(events: list[dict]) -> dict:
    """Upload normalized security events to the SIEM backend."""

    if not events:
        return {
            "status": "skipped",
            "message": "No events to upload."
        }

    device_info = get_device_info()
    device_id = device_info["device_id"]
    token = get_stored_device_token()

    if not token:
        raise RuntimeError(
            "Device token not found. Register the device first."
        )

    for event in events:
        if event.get("device_id") != device_id:
            raise ValueError(
                "Event device_id does not match this agent."
            )

    adapted_events = [
        adapt_event(event, device_info["os_name"])
        for event in events
    ]

    payload = {
        "events": adapted_events
    }

    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json"
    }

    try:
        response = requests.post(
            EVENT_BATCH_URL,
            json=payload,
            headers=headers,
            timeout=API_TIMEOUT
        )

        if response.status_code not in (200, 207):
            raise RuntimeError(
                f"Event upload failed: HTTP "
                f"{response.status_code}: {response.text}"
            )

        return response.json()

    except requests.exceptions.RequestException as error:
        raise RuntimeError(
            f"Could not upload events: {error}"
        ) from error
