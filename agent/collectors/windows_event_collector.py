
import json
import subprocess
import xml.etree.ElementTree as ET


class WindowsEventCollectorError(Exception):
    """Base exception for Windows event collection errors."""


class EventLogPermissionError(WindowsEventCollectorError):
    """Raised when Security log access is denied."""


class EventLogUnavailableError(WindowsEventCollectorError):
    """Raised when the Security log is unavailable."""


class WindowsEventCollector:

    EVENT_TYPES = {
        4624: "Successful Logon",
        4625: "Failed Logon"
    }

    def __init__(self, max_events=20):
        self.max_events = max_events

    def collect_events(self):

        powershell_script = f"""
        $ErrorActionPreference = 'Stop'

        try {{
            Get-WinEvent -FilterHashtable @{{
                LogName = 'Security'
                Id = @(4624, 4625)
            }} -MaxEvents {self.max_events} |
            ForEach-Object {{ $_.ToXml() }} |
            ConvertTo-Json -Compress
        }}
        catch {{
            [Console]::Error.WriteLine($_.Exception.Message)
            exit 1
        }}
        """

        try:
            result = subprocess.run(
                [
                    "powershell.exe",
                    "-NoProfile",
                    "-NonInteractive",
                    "-Command",
                    powershell_script
                ],
                capture_output=True,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=30
            )

        except FileNotFoundError as exc:
            raise WindowsEventCollectorError(
                "PowerShell executable was not found."
            ) from exc

        except subprocess.TimeoutExpired as exc:
            raise WindowsEventCollectorError(
                "Windows event collection timed out."
            ) from exc

        if result.returncode != 0:

            error = result.stderr.strip()

            if "Access is denied" in error or "unauthorized" in error.lower():
                raise EventLogPermissionError(error)

            if "No events were found" in error:
                return []

            if "No matching logs" in error or "does not exist" in error:
                raise EventLogUnavailableError(error)

            raise WindowsEventCollectorError(
                f"PowerShell collection failed: {error}"
            )

        if not result.stdout.strip():
            return []

        try:
            raw_events = json.loads(result.stdout)

        except json.JSONDecodeError as exc:
            raise WindowsEventCollectorError(
                "Unable to decode PowerShell JSON output."
            ) from exc

        # PowerShell returns a single object instead of a list
        # when only one event is returned.
        if isinstance(raw_events, str):
            raw_events = [raw_events]

        if not isinstance(raw_events, list):
            raw_events = [raw_events]

        return [
            self.parse_event(event_xml)
            for event_xml in raw_events
        ]

    def parse_event(self, event_xml):

        try:
            root = ET.fromstring(event_xml)

        except ET.ParseError as exc:
            raise WindowsEventCollectorError(
                "Invalid Windows event XML."
            ) from exc

        namespace = {
            "win": "http://schemas.microsoft.com/win/2004/08/events/event"
        }

        system = root.find("win:System", namespace)

        if system is None:
            raise WindowsEventCollectorError(
                "Windows event System section is missing."
            )

        event_id_element = system.find("win:EventID", namespace)
        time_element = system.find("win:TimeCreated", namespace)
        provider_element = system.find("win:Provider", namespace)
        computer_element = system.find("win:Computer", namespace)

        if event_id_element is None:
            raise WindowsEventCollectorError(
                "Event ID is missing."
            )

        event_id = int(event_id_element.text)

        event_data = {}

        data_section = root.find("win:EventData", namespace)

        if data_section is not None:
            for item in data_section.findall("win:Data", namespace):
                name = item.get("Name")

                if name:
                    event_data[name] = item.text or ""

        logon_type = event_data.get("LogonType")

        if logon_type and logon_type.isdigit():
            logon_type = int(logon_type)

        record = {
            "event_id": event_id,
            "event_type": self.EVENT_TYPES.get(
                event_id, "Unknown Event"
            ),
            "timestamp": (
                time_element.get("SystemTime")
                if time_element is not None else None
            ),
            "computer": (
                computer_element.text
                if computer_element is not None else None
            ),
            "provider": (
                provider_element.get("Name")
                if provider_element is not None else None
            ),
            "logon_type": logon_type,
            "target_user": event_data.get("TargetUserName"),
            "source_ip": event_data.get("IpAddress"),
            "event_data": event_data
        }

        return record
