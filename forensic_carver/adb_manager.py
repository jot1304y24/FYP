from __future__ import annotations

import shutil
import subprocess
from dataclasses import dataclass
from enum import Enum


class DeviceConnectionStatus(str, Enum):
    CONNECTED = "Device connected"
    NOT_CONNECTED = "No device connected"
    ADB_NOT_FOUND = "ADB not found"
    ERROR = "Device check error"


class RootStatus(str, Enum):
    ROOTED = "Rooted"
    NOT_ROOTED = "Not rooted"
    UNKNOWN = "Unknown"


@dataclass(frozen=True)
class DeviceStatus:
    connection: DeviceConnectionStatus
    root: RootStatus
    serial: str | None = None
    message: str = ""

    @property
    def forensic_mode_available(self) -> bool:
        return self.connection is DeviceConnectionStatus.CONNECTED and self.root is RootStatus.ROOTED


class AdbManager:
    def __init__(self, adb_path: str = "adb", timeout_seconds: int = 8):
        self.adb_path = adb_path
        self.timeout_seconds = timeout_seconds

    def check_device(self) -> DeviceStatus:
        if shutil.which(self.adb_path) is None:
            return DeviceStatus(
                connection=DeviceConnectionStatus.ADB_NOT_FOUND,
                root=RootStatus.UNKNOWN,
                message="ADB executable was not found in PATH.",
            )

        devices = self._run_adb(["devices"])
        if devices.returncode != 0:
            return DeviceStatus(
                connection=DeviceConnectionStatus.ERROR,
                root=RootStatus.UNKNOWN,
                message=(devices.stderr or devices.stdout or "Unable to query ADB devices.").strip(),
            )

        serial = self._first_connected_serial(devices.stdout)
        if serial is None:
            return DeviceStatus(
                connection=DeviceConnectionStatus.NOT_CONNECTED,
                root=RootStatus.UNKNOWN,
                message="No authorized Android device is connected.",
            )

        root_status, message = self._check_root(serial)
        return DeviceStatus(
            connection=DeviceConnectionStatus.CONNECTED,
            root=root_status,
            serial=serial,
            message=message,
        )

    def _check_root(self, serial: str) -> tuple[RootStatus, str]:
        root_check = self._run_adb(["-s", serial, "shell", "su", "-c", "id"])
        output = f"{root_check.stdout}\n{root_check.stderr}".strip()
        if root_check.returncode == 0 and "uid=0" in output:
            return RootStatus.ROOTED, "Root shell confirmed using adb shell su -c id."
        if root_check.returncode == 0:
            return RootStatus.UNKNOWN, "su command ran, but root identity was not confirmed."
        return RootStatus.NOT_ROOTED, output or "Root check failed; device is not rooted or su is unavailable."

    def _run_adb(self, args: list[str]) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [self.adb_path, *args],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds,
                check=False,
            )
        except subprocess.TimeoutExpired as exc:
            return subprocess.CompletedProcess(
                args=[self.adb_path, *args],
                returncode=124,
                stdout=exc.stdout if isinstance(exc.stdout, str) else "",
                stderr="ADB command timed out.",
            )
        except OSError as exc:
            return subprocess.CompletedProcess(
                args=[self.adb_path, *args],
                returncode=1,
                stdout="",
                stderr=str(exc),
            )

    def _first_connected_serial(self, adb_devices_output: str) -> str | None:
        for line in adb_devices_output.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2 and parts[1] == "device":
                return parts[0]
        return None

