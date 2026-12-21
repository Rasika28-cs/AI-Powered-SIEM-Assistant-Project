
"""
API client for SIEM Agent device registration and authentication.
"""

import keyring
import requests

from agent.config import (
    DEVICE_REGISTER_URL,
    API_TIMEOUT,
    KEYRING_SERVICE_NAME,
    AGENT_NAME,
    AGENT_VERSION,
)

from agent.device_info import get_device_info


def get_stored_device_token():
    """Retrieve the device token from Windows Credential Manager."""

    device_info = get_device_info()
    device_id = device_info["device_id"]

    return keyring.get_password(KEYRING_SERVICE_NAME, device_id)


def register_device():
    """
    Register this agent with the SIEM backend.

    The backend returns an API key, which is stored securely
    using the operating system's credential manager.
    """

    device_info = get_device_info()

    payload = {
        **device_info,
        "agent_name": AGENT_NAME,
        "agent_version": AGENT_VERSION,
    }

    try:
        response = requests.post(
            DEVICE_REGISTER_URL,
            json=payload,
            headers={"Content-Type": "application/json"},
            timeout=API_TIMEOUT,
        )

        if response.status_code == 409:
            raise RuntimeError(
                "Device is already registered, but no local token was found. "
                "Contact the backend administrator for credential recovery."
            )

        response.raise_for_status()

        result = response.json()
        api_key = result.get("api_key")

        if not api_key:
            raise RuntimeError(
                "Registration response did not contain an API key."
            )

        keyring.set_password(
            KEYRING_SERVICE_NAME,
            device_info["device_id"],
            api_key,
        )

        return {
            "status": "success",
            "message": "Device registered and token stored securely.",
            "device_id": device_info["device_id"],
        }

    except requests.exceptions.RequestException as error:
        raise RuntimeError(
            f"Could not communicate with SIEM backend: {error}"
        ) from error


def ensure_device_registered():
    """Use an existing token or register the device if necessary."""

    token = get_stored_device_token()

    if token:
        return {
            "status": "success",
            "message": "Existing device credentials found.",
        }

    return register_device()
