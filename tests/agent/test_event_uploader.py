
from agent.uploader.event_uploader import (
    adapt_event,
    convert_to_integer,
    convert_to_utc,
)


def test_parsing_status_mapping():
    event = {"parsing_status": "incomplete"}

    result = adapt_event(event, "Windows")

    assert result["parsing_status"] == "partial"


def test_timestamp_converted_to_utc():
    assert convert_to_utc(
        "2026-12-21T10:00:00+05:30"
    ) == "2026-12-21T04:30:00Z"


def test_invalid_timestamp_returns_none():
    assert convert_to_utc("invalid") is None


def test_naive_timestamp_returns_none():
    assert convert_to_utc(
        "2026-12-21T10:00:00"
    ) is None


def test_logon_type_conversion():
    assert convert_to_integer("3") == 3


def test_invalid_integer_returns_none():
    assert convert_to_integer("invalid") is None


def test_source_os_is_added():
    result = adapt_event({}, "Windows")

    assert result["source_os"] == "Windows"


def test_required_parsing_fields():
    result = adapt_event(
        {
            "parsing_status": "complete",
            "parsing_warnings": []
        },
        "Windows"
    )

    assert result["parsing_status"] == "success"
    assert result["parsing_warnings"] == []
