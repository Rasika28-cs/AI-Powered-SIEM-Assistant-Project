
"""
Collect system information and maintain persistent device identity.
"""

import platform
import socket
import uuid
from pathlib import Path


DEVICE_ID_FILE = Path(__file__).resolve().parent / ".device_id"


def get_device_id() -> str:
    """
    Generate a device UUID once and reuse it on future executions.
    """

    if DEVICE_ID_FILE.exists():
        device_id = DEVICE_ID_FILE.read_text(
            encoding="utf-8"
        ).strip()

        try:
            return str(uuid.UUID(device_id))
        except ValueError:
            pass

    device_id = str(uuid.uuid4())

    DEVICE_ID_FILE.write_text(
        device_id,
        encoding="utf-8"
    )

    return device_id


def get_device_info():
    """
    Collect basic information about the computer
    running the SIEM Agent.
    """

    return {
        "device_id": get_device_id(),
        "hostname": socket.gethostname(),
        "os_name": platform.system(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor()
    }
