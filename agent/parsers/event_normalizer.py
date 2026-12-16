
"""Normalize raw Windows Security Event Log records."""

from datetime import datetime
from typing import Any


SUCCESS_EVENT_ID = 4624
FAILED_EVENT_ID = 4625


def get_event_data_value(
    event_data: Any,
    possible_names: tuple[str, ...]
) -> str | None:
    """Find a value in event_data, ignoring key case."""

    if not isinstance(event_data, dict):
        return None

    normalized_data = {
        str(key).lower(): value
        for key, value in event_data.items()
    }

    for name in possible_names:
        value = normalized_data.get(name.lower())

        if value is not None and str(value).strip():
            return str(value).strip()

    return None


def normalize_timestamp(value: Any) -> str | None:
    """Validate an ISO 8601 timestamp."""

    if not isinstance(value, str) or not value.strip():
        return None

    value = value.strip()

    try:
        datetime.fromisoformat(value.replace("Z", "+00:00"))
        return value
    except ValueError:
        return None


def normalize_event(raw_event: dict) -> dict:
    """Convert one raw event into a standardized event."""

    warnings = []

    event_data = raw_event.get("event_data", {})

    # Normalize Event ID
    try:
        event_id = int(raw_event.get("event_id"))
    except (ValueError, TypeError):
        event_id = None
        warnings.append("Missing or invalid event ID")

    # Classify event using Windows Event ID
    if event_id == SUCCESS_EVENT_ID:
        event_type = "successful_login"
        event_category = "authentication"

    elif event_id == FAILED_EVENT_ID:
        event_type = "failed_login"
        event_category = "authentication"

    else:
        event_type = "unknown"
        event_category = "unknown"

    # Extract username
    username = raw_event.get("target_user")

    if not username or str(username).strip() in ("", "-"):
        username = get_event_data_value(
            event_data,
            ("TargetUserName",)
        )

    if username and str(username).strip() != "-":
        username = str(username).strip()
    else:
        username = None
        warnings.append("Username unavailable")

    # Extract timestamp
    timestamp = normalize_timestamp(
        raw_event.get("timestamp")
    )

    if timestamp is None:
        warnings.append("Missing or invalid timestamp")

    # Extract source IP
    source_ip = raw_event.get("source_ip")

    if not source_ip or str(source_ip).strip() in ("", "-"):
        source_ip = get_event_data_value(
            event_data,
            ("IpAddress",)
        )

    if source_ip and str(source_ip).strip() != "-":
        source_ip = str(source_ip).strip()
    else:
        source_ip = None

    # Optional fields
    computer = raw_event.get("computer")
    provider = raw_event.get("provider")
    logon_type = raw_event.get("logon_type")

    return {
        "event_id": event_id,
        "event_type": event_type,
        "event_category": event_category,
        "timestamp": timestamp,
        "username": username,
        "source_ip": source_ip,
        "computer": computer,
        "provider": provider,
        "logon_type": logon_type,
        "raw_event_data": event_data,
        "parsing_status": (
            "complete" if not warnings else "incomplete"
        ),
        "parsing_warnings": warnings
    }


def normalize_events(raw_events: list) -> dict:
    """Normalize multiple events and skip malformed entries."""

    normalized_events = []
    errors = []

    for index, raw_event in enumerate(raw_events):

        if not isinstance(raw_event, dict):
            errors.append({
                "index": index,
                "error": "Event is not a dictionary"
            })
            continue

        try:
            normalized_events.append(
                normalize_event(raw_event)
            )

        except Exception as error:
            errors.append({
                "index": index,
                "error": str(error)
            })

    return {
        "events": normalized_events,
        "errors": errors
    }
