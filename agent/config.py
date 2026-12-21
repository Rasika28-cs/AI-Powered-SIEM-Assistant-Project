
"""
Configuration settings for the SIEM Agent.
"""

AGENT_NAME = "AI-SIEM-Agent"
AGENT_VERSION = "1.0.0"

LOG_LEVEL = "INFO"

# Backend configuration
API_BASE_URL = "http://localhost:5000"

DEVICE_REGISTER_URL = f"{API_BASE_URL}/api/devices/register"
DEVICE_AUTH_URL = f"{API_BASE_URL}/api/devices/authenticate"
EVENT_BATCH_URL = f"{API_BASE_URL}/api/v1/events/batch"

# HTTP configuration
API_TIMEOUT = 10

# Secure credential storage
KEYRING_SERVICE_NAME = "AI-SIEM-Agent"
