
from agent.config import AGENT_NAME, AGENT_VERSION
from agent.logger import setup_logger
from agent.device_info import get_device_info

from agent.collectors.windows_event_collector import (
    WindowsEventCollector,
    WindowsEventCollectorError
)

from agent.parsers.event_normalizer import normalize_events

from agent.uploader.api_client import ensure_device_registered
from agent.uploader.event_uploader import upload_events


def main():
    # Initialize logger
    logger = setup_logger()

    logger.info("Starting %s version %s", AGENT_NAME, AGENT_VERSION)

    # Collect device information
    device_info = get_device_info()

    logger.info("Device information collected successfully")

    # Display agent and device information
    print("\n========== SIEM AGENT ==========")
    print(f"Agent Name: {AGENT_NAME}")
    print(f"Agent Version: {AGENT_VERSION}")

    print("\n========== DEVICE INFORMATION ==========")

    for key, value in device_info.items():
        print(f"{key}: {value}")

    # Collect Windows authentication events
    print("\n========== SECURITY EVENT COLLECTION ==========")

    try:
        collector = WindowsEventCollector(max_events=20)
        raw_events = collector.collect_events()

        logger.info(
            "Collected %d raw Windows security events",
            len(raw_events)
        )

        print(f"Total Raw Events Retrieved: {len(raw_events)}")

        # Normalize collected events
        print("\n========== EVENT NORMALIZATION ==========")

        normalization_result = normalize_events(raw_events)

        normalized_events = normalization_result["events"]
        normalization_errors = normalization_result["errors"]

        logger.info(
            "Successfully normalized %d events",
            len(normalized_events)
        )

        logger.info(
            "Event normalization errors: %d",
            len(normalization_errors)
        )

        print(f"Normalized Events: {len(normalized_events)}")
        print(f"Normalization Errors: {len(normalization_errors)}")

        # Display normalized events
        for event in normalized_events:
            print("\n------------------------------")
            print(f"Event ID: {event['event_id']}")
            print(f"Event Type: {event['event_type']}")
            print(f"Event Category: {event['event_category']}")
            print(f"Timestamp: {event['timestamp']}")
            print(f"Username: {event['username']}")
            print(f"Source IP: {event['source_ip']}")
            print(f"Computer: {event['computer']}")
            print(f"Provider: {event['provider']}")
            print(f"Logon Type: {event['logon_type']}")
            print(f"Parsing Status: {event['parsing_status']}")

            if event["parsing_warnings"]:
                print("Parsing Warnings:")

                for warning in event["parsing_warnings"]:
                    print(f"  - {warning}")

        # Display malformed event errors
        if normalization_errors:
            print("\n========== NORMALIZATION ERRORS ==========")

            for error in normalization_errors:
                logger.warning(
                    "Event normalization failed at index %s: %s",
                    error["index"],
                    error["error"]
                )

                print(
                    f"Event Index {error['index']}: "
                    f"{error['error']}"
                )

        # Register device and upload normalized events
        print("\n========== EVENT UPLOAD ==========")

        if normalized_events:
            try:
                registration_result = ensure_device_registered()

                logger.info(
                    "Device registration status: %s",
                    registration_result["message"]
                )

                print(registration_result["message"])

                upload_result = upload_events(normalized_events)

                logger.info(
                    "Event upload response: %s",
                    upload_result
                )

                print("Event upload completed.")
                print(f"Backend Response: {upload_result}")

            except (RuntimeError, ValueError) as error:
                logger.error("Event upload failed: %s", error)
                print(f"Event Upload Failed: {error}")

        else:
            logger.info("No normalized events available for upload.")
            print("No events available for upload.")

    except WindowsEventCollectorError as error:
        logger.error("Security event collection failed: %s", error)
        print(f"Security Event Collection Error: {error}")

    logger.info("Agent initialization completed successfully")


if __name__ == "__main__":
    main()
