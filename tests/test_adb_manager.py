from __future__ import annotations

import subprocess
import unittest
from unittest.mock import patch

from forensic_carver.adb_manager import AdbManager, DeviceConnectionStatus, RootStatus


class AdbManagerTests(unittest.TestCase):
    def test_reports_adb_not_found(self) -> None:
        with patch("forensic_carver.adb_manager.shutil.which", return_value=None):
            status = AdbManager().check_device()

        self.assertIs(status.connection, DeviceConnectionStatus.ADB_NOT_FOUND)
        self.assertIs(status.root, RootStatus.UNKNOWN)
        self.assertFalse(status.forensic_mode_available)

    def test_reports_no_connected_device(self) -> None:
        manager = AdbManager()
        with patch("forensic_carver.adb_manager.shutil.which", return_value="adb"), patch.object(
            manager,
            "_run_adb",
            return_value=subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\n\n", ""),
        ):
            status = manager.check_device()

        self.assertIs(status.connection, DeviceConnectionStatus.NOT_CONNECTED)
        self.assertIs(status.root, RootStatus.UNKNOWN)
        self.assertFalse(status.forensic_mode_available)

    def test_enables_forensic_mode_only_for_rooted_device(self) -> None:
        manager = AdbManager()
        responses = [
            subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\nABC123\tdevice\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 0, "uid=0(root) gid=0(root)\n", ""),
        ]
        with patch("forensic_carver.adb_manager.shutil.which", return_value="adb"), patch.object(
            manager,
            "_run_adb",
            side_effect=responses,
        ):
            status = manager.check_device()

        self.assertIs(status.connection, DeviceConnectionStatus.CONNECTED)
        self.assertEqual(status.serial, "ABC123")
        self.assertIs(status.root, RootStatus.ROOTED)
        self.assertTrue(status.forensic_mode_available)

    def test_connected_non_rooted_device_keeps_forensic_mode_disabled(self) -> None:
        manager = AdbManager()
        responses = [
            subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\nABC123\tdevice\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "su: not found\n"),
        ]
        with patch("forensic_carver.adb_manager.shutil.which", return_value="adb"), patch.object(
            manager,
            "_run_adb",
            side_effect=responses,
        ):
            status = manager.check_device()

        self.assertIs(status.connection, DeviceConnectionStatus.CONNECTED)
        self.assertIs(status.root, RootStatus.NOT_ROOTED)
        self.assertFalse(status.forensic_mode_available)


if __name__ == "__main__":
    unittest.main()

