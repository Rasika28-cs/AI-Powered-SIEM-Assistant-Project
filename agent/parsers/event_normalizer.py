
"""
Normalize raw Windows security events into a consistent SIEM event format.

Day 4 additions:
- Unique event UID
- Schema version
- Persistent device ID
"""

import uuid
from datetime import datetime
from typing import Any

from agent.device_info import get_device_id


# Windows Security Event IDs
SUCCESS_EVENT_ID = 4624
FAILED_EVENT_ID = 4625

# Event schema version
SCHEMA_VERSION = "1.0"


def get_event_data_value(
    event_data: Any,
    possible_names: list[str]
) -> Any:
    """
    Retrieve a value from event_data using case-insensitive key matching.
    """

    if not isinstance(event_data, dict):
        return None

    for possible_name in possible_names:
        for key, value in event_data.items():
            if key.lower() == possible_name.lower():
                return value

    return None


def normalize_timestamp(timestamp: Any) -> str | None:
    """
    Validate an ISO-format timestamp.

    Returns the original timestamp if valid, otherwise None.
    """

    if not isinstance(timestamp, str) or not timestamp.strip():
        return None

    try:
        datetime.fromisoformat(
            timestamp.replace("Z", "+00:00")
        )
        return timestamp

    except ValueError:
        return None


def normalize_event(raw_event: dict[str, Any]) -> dict[str, Any]:
    """
    Normalize one raw Windows security event.
    """

    warnings = []

    # --------------------------------------------------
    # 1. Extract Event ID
    # --------------------------------------------------

    try:
        event_id = int(raw_event.get("event_id"))
    except (TypeError, ValueError):
        event_id = None
        warnings.append("Missing or invalid event ID")

    # --------------------------------------------------
    # 2. Identify event type and category
    # --------------------------------------------------

    if event_id == SUCCESS_EVENT_ID:
        event_type = "successful_login"
        event_category = "authentication"

    elif event_id == FAILED_EVENT_ID:
        event_type = "failed_login"
        event_category = "authentication"

    else:
        event_type = "unknown"
        event_category = "unknown"

    # --------------------------------------------------
    # 3. Extract event data
    # --------------------------------------------------

    event_data = raw_event.get("event_data", {})

    # --------------------------------------------------
    # 4. Extract username
    # --------------------------------------------------

    # --------------------------------------------------
# 4. Extract username
# --------------------------------------------------

    username = raw_event.get("target_user")

    # Treat empty values and "-" as unavailable.
    if username in (None, "", "-"):
        username = get_event_data_value(
            event_data,
            ["TargetUserName"]
        )

    if username in (None, "", "-"):
        username = None
        warnings.append("Username unavailable")

    # --------------------------------------------------
    # 5. Extract and validate timestamp
    # --------------------------------------------------

    timestamp = normalize_timestamp(
        raw_event.get("timestamp")
    )

    if timestamp is None:
        warnings.append("Missing or invalid timestamp")

    # --------------------------------------------------
    # 6. Extract source IP
    # --------------------------------------------------

    source_ip = (
        raw_event.get("source_ip")
        or get_event_data_value(
            event_data,
            ["IpAddress"]
        )
    )

    # Windows may use "-" when an IP is unavailable.
    if source_ip == "-":
        source_ip = None

    # --------------------------------------------------
    # 7. Extract additional event information
    # --------------------------------------------------

    computer = raw_event.get("computer")
    provider = raw_event.get("provider")

    logon_type = (
        raw_event.get("logon_type")
        or get_event_data_value(
            event_data,
            ["LogonType"]
        )
    )

    # --------------------------------------------------
    # 8. Day 4: Generate event identity
    # --------------------------------------------------

    event_uid = str(uuid.uuid4())

    # Reuse the persistent device identity.
    device_id = get_device_id()

    # --------------------------------------------------
    # 9. Determine parsing status
    # --------------------------------------------------

    parsing_status = (
        "complete" if not warnings else "incomplete"
    )

    # --------------------------------------------------
    # 10. Return normalized event
    # --------------------------------------------------

    return {
        # Day 4 fields
        "event_uid": event_uid,
        "schema_version": SCHEMA_VERSION,
        "device_id": device_id,

        # Existing Day 3 fields
        "event_id": event_id,
        "event_type": event_type,
        "event_category": event_category,
        "timestamp": timestamp,
        "username": username,
        "source_ip": source_ip,
        "computer": computer,
        "provider": provider,
        "logon_type": logon_type,
        "raw_event_data": raw_event,
        "parsing_status": parsing_status,
        "parsing_warnings": warnings
    }


def normalize_events(
    raw_events: list[dict[str, Any]]
) -> dict[str, Any]:
    """
    Normalize multiple raw events.

    Invalid non-dictionary events are skipped and recorded
    in the errors list.
    """

    normalized_events = []
    errors = []

    for index, raw_event in enumerate(raw_events):

        if not isinstance(raw_event, dict):
            errors.append({
                "index": index,
                "error": "Event is not a dictionary"
            })
            continue

        normalized_event = normalize_event(raw_event)
        normalized_events.append(normalized_event)

    return {
        "events": normalized_events,
        "errors": errors
    }
