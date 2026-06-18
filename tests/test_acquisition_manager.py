from __future__ import annotations

import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import Protocol, cast
from unittest.mock import MagicMock, patch

from forensic_carver.acquisition_manager import (
    AcquisitionManager,
    AcquisitionMode,
    AndroidDeviceState,
)
from forensic_carver.adb_manager import RootStatus


class AdbCall(Protocol):
    args: tuple[list[str], ...]


class AcquisitionManagerTests(unittest.TestCase):
    def test_detects_unauthorized_device(self) -> None:
        manager = AcquisitionManager()
        with patch("forensic_carver.acquisition_manager.shutil.which", return_value="adb"), patch.object(
            manager,
            "_run_adb",
            return_value=subprocess.CompletedProcess(
                ["adb", "devices"],
                0,
                "List of devices attached\nABC123\tunauthorized\n",
                "",
            ),
        ):
            status = manager.detect_device()

        self.assertIs(status.state, AndroidDeviceState.UNAUTHORIZED)
        self.assertEqual(status.serial, "ABC123")
        self.assertIs(status.root, RootStatus.UNKNOWN)
        self.assertFalse(status.forensic_mode_available)

    def test_logical_acquisition_builds_local_bin_stream(self) -> None:
        manager = AcquisitionManager()
        responses = [
            subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\nABC123\tdevice\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "su: not found\n"),
            subprocess.CompletedProcess(
                ["adb", "shell"],
                0,
                "/sdcard/DCIM/sample.jpg\n/sdcard/DCIM/video.mp4\n",
                "",
            ),
            subprocess.CompletedProcess(["adb", "pull"], 0, "pulled\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 0, "", ""),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "remote object does not exist\n"),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "remote object does not exist\n"),
        ]

        with tempfile.TemporaryDirectory() as temp, patch(
            "forensic_carver.acquisition_manager.shutil.which",
            return_value="adb",
        ), patch.object(manager, "_run_adb", side_effect=responses) as run_adb_mock_object:
            run_adb_mock = cast(MagicMock, run_adb_mock_object)
            acquisition_dir = Path(temp)
            logical_file = acquisition_dir / "logical" / "DCIM" / "sample.jpg"
            logical_file.parent.mkdir(parents=True)
            logical_file.write_bytes(b"\xff\xd8demo\xff\xd9")

            log_messages: list[str] = []
            result = manager.acquire(AcquisitionMode.LOGICAL, acquisition_dir, progress=log_messages.append)
            self.assertEqual(result.mode, AcquisitionMode.LOGICAL)
            self.assertEqual(result.evidence_path.name, "logical_acquisition.bin")
            self.assertTrue(result.evidence_path.exists())
            self.assertIn(b"\xff\xd8demo\xff\xd9", result.evidence_path.read_bytes())
            self.assertIn("Creating temp_acquisition directory...", log_messages)
            self.assertIn("Acquisition workspace ready.", log_messages)
            self.assertIn("Creating logical workspace...", log_messages)
            self.assertIn("Creating DCIM directory...", log_messages)
            self.assertIn("Creating Pictures directory...", log_messages)
            self.assertIn("Creating Download directory...", log_messages)
            self.assertIn("Logical workspace ready.", log_messages)
            self.assertIn("DCIM exists: True", log_messages)
            self.assertIn("Pictures exists: True", log_messages)
            self.assertIn("Download exists: True", log_messages)
            self.assertTrue((acquisition_dir / "logical" / "DCIM").exists())
            self.assertTrue((acquisition_dir / "logical" / "Pictures").exists())
            self.assertTrue((acquisition_dir / "logical" / "Download").exists())
            self.assertIn("Starting adb pull...", log_messages)
            self.assertIn("DCIM extraction successful.", log_messages)
            self.assertIn("No files extracted from Pictures.", log_messages)
            self.assertIn("Download extraction skipped.", log_messages)
            self.assertIn("Downloads extraction skipped.", log_messages)
            self.assertIn("Building logical evidence stream...", log_messages)
            self.assertIn("Logical evidence stream ready.", log_messages)

            pull_calls = cast(
                list[AdbCall],
                [call for call in run_adb_mock.call_args_list if len(call.args[0]) > 2 and call.args[0][2] == "pull"],
            )
            self.assertEqual(len(pull_calls), 1)
            self.assertEqual(pull_calls[0].args[0][-1], str(acquisition_dir / "logical" / "DCIM" / "sample.jpg"))

    def test_logical_acquisition_ignores_non_image_download_files(self) -> None:
        manager = AcquisitionManager()
        responses = [
            subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\nABC123\tdevice\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "su: not found\n"),
            subprocess.CompletedProcess(["adb", "shell"], 0, "", ""),
            subprocess.CompletedProcess(["adb", "shell"], 0, "", ""),
            subprocess.CompletedProcess(["adb", "shell"], 0, "/sdcard/Download/movie.mp4\n/sdcard/Download/archive.zip\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 0, "/sdcard/Downloads/app.apk\n", ""),
        ]

        with tempfile.TemporaryDirectory() as temp, patch(
            "forensic_carver.acquisition_manager.shutil.which",
            return_value="adb",
        ), patch.object(manager, "_run_adb", side_effect=responses) as run_adb_mock_object:
            run_adb_mock = cast(MagicMock, run_adb_mock_object)
            log_messages: list[str] = []
            result = manager.acquire(AcquisitionMode.LOGICAL, Path(temp), progress=log_messages.append)

        pull_calls = [call for call in run_adb_mock.call_args_list if len(call.args[0]) > 2 and call.args[0][2] == "pull"]
        self.assertEqual(pull_calls, [])
        self.assertFalse(result.evidence_path.exists())
        self.assertIn("Download extraction skipped.", log_messages)
        self.assertIn("Downloads extraction skipped.", log_messages)
        self.assertIn("No logical evidence files extracted.", log_messages)

    def test_logical_acquisition_aborts_gracefully_when_no_files_are_extracted(self) -> None:
        manager = AcquisitionManager()
        responses = [
            subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\nABC123\tdevice\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "su: not found\n"),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "remote object does not exist\n"),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "remote object does not exist\n"),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "remote object does not exist\n"),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "remote object does not exist\n"),
        ]

        with tempfile.TemporaryDirectory() as temp, patch(
            "forensic_carver.acquisition_manager.shutil.which",
            return_value="adb",
        ), patch.object(manager, "_run_adb", side_effect=responses):
            acquisition_dir = Path(temp)
            log_messages: list[str] = []
            result = manager.acquire(AcquisitionMode.LOGICAL, acquisition_dir, progress=log_messages.append)

        self.assertEqual(result.mode, AcquisitionMode.LOGICAL)
        self.assertFalse(result.evidence_path.exists())
        self.assertEqual(result.message, "Logical acquisition completed with no evidence files.")
        self.assertIn("No logical evidence files extracted.", log_messages)

    def test_forensic_acquisition_requires_root(self) -> None:
        manager = AcquisitionManager()
        responses = [
            subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\nABC123\tdevice\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 1, "", "su: not found\n"),
        ]

        with tempfile.TemporaryDirectory() as temp, patch(
            "forensic_carver.acquisition_manager.shutil.which",
            return_value="adb",
        ), patch.object(manager, "_run_adb", side_effect=responses):
            with self.assertRaises(RuntimeError):
                manager.acquire(AcquisitionMode.FORENSIC, Path(temp))

    def test_forensic_acquisition_pulls_root_dump(self) -> None:
        manager = AcquisitionManager()
        responses = [
            subprocess.CompletedProcess(["adb", "devices"], 0, "List of devices attached\nABC123\tdevice\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 0, "uid=0(root) gid=0(root)\n", ""),
            subprocess.CompletedProcess(["adb", "shell"], 0, "4096 bytes copied\n", ""),
            subprocess.CompletedProcess(["adb", "pull"], 0, "pulled\n", ""),
        ]

        with tempfile.TemporaryDirectory() as temp, patch(
            "forensic_carver.acquisition_manager.shutil.which",
            return_value="adb",
        ), patch.object(manager, "_run_adb", side_effect=responses):
            acquisition_dir = Path(temp)
            result = manager.acquire(AcquisitionMode.FORENSIC, acquisition_dir)

        self.assertEqual(result.mode, AcquisitionMode.FORENSIC)
        self.assertEqual(result.evidence_path, Path(temp) / "dump.img")


if __name__ == "__main__":
    unittest.main()
