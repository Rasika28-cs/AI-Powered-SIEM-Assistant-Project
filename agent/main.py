
from agent.config import AGENT_NAME, AGENT_VERSION
from agent.logger import setup_logger
from agent.device_info import get_device_info


def main():
    # Initialize logger
    logger = setup_logger()

    logger.info("Starting %s version %s", AGENT_NAME, AGENT_VERSION)

    # Collect device information
    device_info = get_device_info()

    logger.info("Device information collected successfully")

    # Display device information
    print("\n========== SIEM AGENT ==========")

    print(f"Agent Name: {AGENT_NAME}")
    print(f"Agent Version: {AGENT_VERSION}")

    print("\n========== DEVICE INFORMATION ==========")

    for key, value in device_info.items():
        print(f"{key}: {value}")

    logger.info("Agent initialization completed successfully")


if __name__ == "__main__":
    main()
