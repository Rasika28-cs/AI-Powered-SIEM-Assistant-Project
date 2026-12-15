
import platform
import socket


def get_device_info():
    """
    Collect basic information about the computer
    running the SIEM agent.
    """

    device_info = {
        "hostname": socket.gethostname(),
        "os_name": platform.system(),
        "os_version": platform.version(),
        "architecture": platform.machine(),
        "processor": platform.processor()
    }

    return device_info
