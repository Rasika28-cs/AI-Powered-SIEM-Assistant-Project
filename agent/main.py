
from agent.config import AGENT_NAME, AGENT_VERSION
from agent.logger import setup_logger
from agent.device_info import get_device_info

from agent.collectors.windows_event_collector import (
    WindowsEventCollector,
    WindowsEventCollectorError
)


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
        events = collector.collect_events()

        logger.info("Collected %d Windows security events", len(events))

        print(f"Total Events Retrieved: {len(events)}")

        for event in events:
            print("\n------------------------------")
            print(f"Event ID: {event['event_id']}")
            print(f"Event Type: {event['event_type']}")
            print(f"Timestamp: {event['timestamp']}")
            print(f"Target User: {event['target_user']}")
            print(f"Logon Type: {event['logon_type']}")
            print(f"Source IP: {event['source_ip']}")

    except WindowsEventCollectorError as error:
        logger.error("Security event collection failed: %s", error)
        print(f"Security Event Collection Error: {error}")

    logger.info("Agent initialization completed successfully")


if __name__ == "__main__":
    main()
