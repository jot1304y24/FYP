from __future__ import annotations

import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Callable

from .adb_manager import RootStatus
from .models import DeviceInfo


class AcquisitionMode(str, Enum):
    LOGICAL = "Logical Mode"
    FORENSIC = "Forensic Mode"


class AndroidDeviceState(str, Enum):
    CONNECTED = "Connected"
    UNAUTHORIZED = "Unauthorized"
    NOT_CONNECTED = "Not connected"
    ADB_NOT_FOUND = "ADB not found"
    ERROR = "Error"


@dataclass(frozen=True)
class AndroidDeviceInfo:
    serial: str | None
    state: AndroidDeviceState
    root: RootStatus = RootStatus.UNKNOWN
    message: str = ""

    @property
    def forensic_mode_available(self) -> bool:
        return self.state is AndroidDeviceState.CONNECTED and self.root is RootStatus.ROOTED


@dataclass(frozen=True)
class AcquisitionResult:
    mode: AcquisitionMode
    evidence_path: Path
    acquisition_dir: Path
    message: str


ProgressCallback = Callable[[str], None]


class AcquisitionManager:
    LOGICAL_PATHS = ["/sdcard/DCIM", "/sdcard/Pictures", "/sdcard/Download", "/sdcard/Downloads"]
    PRIMARY_IMAGE_PATHS = {"/sdcard/DCIM", "/sdcard/Pictures"}
    OPTIONAL_LOGICAL_PATHS = {"/sdcard/Download", "/sdcard/Downloads"}
    IMAGE_EXTENSIONS = {".jpg", ".jpeg", ".png"}
    DEVICE_DUMP_PATH = "/sdcard/dump.img"

    def __init__(self, adb_path: str = "adb", timeout_seconds: int = 120):
        self.adb_path = adb_path
        self.timeout_seconds = timeout_seconds

    def detect_device(self) -> AndroidDeviceInfo:
        if shutil.which(self.adb_path) is None:
            return AndroidDeviceInfo(None, AndroidDeviceState.ADB_NOT_FOUND, message="ADB executable was not found.")

        devices = self._run_adb(["devices"], timeout_seconds=10)
        if devices.returncode != 0:
            return AndroidDeviceInfo(
                None,
                AndroidDeviceState.ERROR,
                message=(devices.stderr or devices.stdout or "Unable to query ADB devices.").strip(),
            )

        serial, state = self._first_device(devices.stdout)
        if serial is None or state is None:
            return AndroidDeviceInfo(None, AndroidDeviceState.NOT_CONNECTED, message="No Android device detected.")
        if state == "unauthorized":
            return AndroidDeviceInfo(
                serial,
                AndroidDeviceState.UNAUTHORIZED,
                RootStatus.UNKNOWN,
                "Device is connected but not authorized for ADB.",
            )
        if state != "device":
            return AndroidDeviceInfo(serial, AndroidDeviceState.ERROR, RootStatus.UNKNOWN, f"ADB device state: {state}")

        root_status, message = self.check_root(serial)
        return AndroidDeviceInfo(serial, AndroidDeviceState.CONNECTED, root_status, message)

    def check_root(self, serial: str) -> tuple[RootStatus, str]:
        root_check = self._run_adb(["-s", serial, "shell", "su", "-c", "id"], timeout_seconds=10)
        output = f"{root_check.stdout}\n{root_check.stderr}".strip()
        if root_check.returncode == 0 and "uid=0" in output:
            return RootStatus.ROOTED, "Root shell confirmed using adb shell su -c id."
        if root_check.returncode == 0:
            return RootStatus.UNKNOWN, "su command ran, but root identity was not confirmed."
        return RootStatus.NOT_ROOTED, output or "Root check failed; device is not rooted or su is unavailable."

    def collect_device_info(self, serial: str, root_status: RootStatus) -> DeviceInfo:
        def getprop(name: str) -> str:
            result = self._run_adb(["-s", serial, "shell", "getprop", name], timeout_seconds=10)
            return result.stdout.strip() if result.returncode == 0 else ""

        return DeviceInfo(
            manufacturer=getprop("ro.product.manufacturer"),
            model=getprop("ro.product.model"),
            android_version=getprop("ro.build.version.release"),
            serial_number=serial,
            sdk_version=getprop("ro.build.version.sdk"),
            root_status=root_status.value,
            brand=getprop("ro.product.brand"),
            device_codename=getprop("ro.product.device"),
            connected=True,
        )

    def acquire(
        self,
        mode: AcquisitionMode,
        acquisition_dir: Path,
        progress: ProgressCallback | None = None,
    ) -> AcquisitionResult:
        device = self.detect_device()
        if device.state is not AndroidDeviceState.CONNECTED or device.serial is None:
            raise RuntimeError(device.message or "No authorized Android device is connected.")

        workspace_dir = self._prepare_default_workspace(progress)
        acquisition_dir = Path(acquisition_dir)
        try:
            acquisition_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            if acquisition_dir == Path.cwd() / "temp_acquisition":
                acquisition_dir = workspace_dir
            else:
                raise RuntimeError(f"Unable to create acquisition directory: {exc}") from exc
        if mode is AcquisitionMode.FORENSIC:
            return self._acquire_forensic(device, acquisition_dir, progress)
        return self._acquire_logical(device, acquisition_dir, progress)

    def _prepare_default_workspace(self, progress: ProgressCallback | None) -> Path:
        self._emit(progress, "Creating temp_acquisition directory...")
        workspace_dir = Path.cwd() / "temp_acquisition"
        try:
            workspace_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            fallback_dir = Path(tempfile.gettempdir()) / "deep_carving_temp_acquisition"
            fallback_dir.mkdir(parents=True, exist_ok=True)
            self._emit(progress, f"Default workspace unavailable; using fallback: {fallback_dir} ({exc})")
            self._emit(progress, "Acquisition workspace ready.")
            return fallback_dir

        self._emit(progress, "Acquisition workspace ready.")
        return workspace_dir

    def _acquire_logical(
        self,
        device: AndroidDeviceInfo,
        acquisition_dir: Path,
        progress: ProgressCallback | None,
    ) -> AcquisitionResult:
        logical_dir = self._prepare_logical_workspace(acquisition_dir, progress)
        evidence_path = acquisition_dir / "logical_acquisition.bin"
        if evidence_path.exists():
            evidence_path.unlink()
        self._emit(progress, "Logical acquisition started.")

        for source in self.LOGICAL_PATHS:
            folder_name = source.rsplit("/", 1)[-1]
            extracted_dir = logical_dir / folder_name
            self._emit(progress, f"Pulling {source}...")
            files = self._list_remote_files(device.serial or "", source)
            if files is None:
                if source in self.OPTIONAL_LOGICAL_PATHS:
                    self._emit(progress, f"{folder_name} extraction skipped.")
                else:
                    self._emit(progress, f"Skipped {source}: remote path is not accessible or contains no file list.")
                continue
            files = [remote_file for remote_file in files if self._is_supported_image(remote_file)]
            if not files:
                if source in self.OPTIONAL_LOGICAL_PATHS:
                    self._emit(progress, f"{folder_name} extraction skipped.")
                else:
                    self._emit(progress, f"No files extracted from {folder_name}.")
                continue

            for remote_file in files:
                relative_path = self._relative_remote_path(source, remote_file)
                destination = extracted_dir / relative_path
                try:
                    destination.parent.mkdir(parents=True, exist_ok=True)
                except OSError as exc:
                    self._emit(progress, f"Skipped {remote_file}: unable to prepare local folder ({exc})")
                    continue
                self._emit(progress, "Starting adb pull...")
                pull = self._run_adb(["-s", device.serial or "", "pull", remote_file, str(destination)])
                if pull.returncode != 0:
                    self._emit(progress, f"Skipped {remote_file}: {(pull.stderr or pull.stdout).strip()}")

            self._emit_extraction_status(folder_name, extracted_dir, progress)

        if not self._build_logical_stream(acquisition_dir, logical_dir, evidence_path, progress):
            return AcquisitionResult(
                AcquisitionMode.LOGICAL,
                evidence_path,
                acquisition_dir,
                "Logical acquisition completed with no evidence files.",
            )
        return AcquisitionResult(
            AcquisitionMode.LOGICAL,
            evidence_path,
            acquisition_dir,
            "Logical acquisition completed.",
        )

    def _prepare_logical_workspace(self, acquisition_dir: Path, progress: ProgressCallback | None) -> Path:
        self._emit(progress, "Creating logical workspace...")
        workspace = Path(acquisition_dir)
        logical_dir = workspace / "logical"
        dcim_dir = logical_dir / "DCIM"
        pictures_dir = logical_dir / "Pictures"
        download_dir = logical_dir / "Download"
        downloads_dir = logical_dir / "Downloads"

        workspace.mkdir(parents=True, exist_ok=True)
        logical_dir.mkdir(parents=True, exist_ok=True)
        self._emit(progress, "Creating DCIM directory...")
        dcim_dir.mkdir(parents=True, exist_ok=True)
        self._emit(progress, "Creating Pictures directory...")
        pictures_dir.mkdir(parents=True, exist_ok=True)
        self._emit(progress, "Creating Download directory...")
        download_dir.mkdir(parents=True, exist_ok=True)
        downloads_dir.mkdir(parents=True, exist_ok=True)

        self._emit(progress, f"DCIM exists: {dcim_dir.exists()}")
        self._emit(progress, f"Pictures exists: {pictures_dir.exists()}")
        self._emit(progress, f"Download exists: {download_dir.exists()}")
        self._emit(progress, "Logical workspace ready.")
        return logical_dir

    def _emit_extraction_status(
        self,
        folder_name: str,
        extracted_dir: Path,
        progress: ProgressCallback | None,
    ) -> None:
        if self._contains_files(extracted_dir):
            self._emit(progress, f"{folder_name} extraction successful.")
        else:
            self._emit(progress, f"No files extracted from {folder_name}.")

    def _list_remote_files(self, serial: str, source: str) -> list[str] | None:
        listing = self._run_adb(["-s", serial, "shell", "find", source, "-type", "f", "-print"])
        if listing.returncode != 0:
            return None
        return [
            line.strip()
            for line in listing.stdout.splitlines()
            if line.strip().startswith(source.rstrip("/") + "/")
        ]

    def _is_supported_image(self, path: str | Path) -> bool:
        return Path(path).suffix.lower() in self.IMAGE_EXTENSIONS

    def _relative_remote_path(self, source: str, remote_file: str) -> Path:
        prefix = source.rstrip("/") + "/"
        if remote_file.startswith(prefix):
            return Path(remote_file[len(prefix) :])
        return Path(remote_file.rsplit("/", 1)[-1])

    def _acquire_forensic(
        self,
        device: AndroidDeviceInfo,
        acquisition_dir: Path,
        progress: ProgressCallback | None,
    ) -> AcquisitionResult:
        if device.root is not RootStatus.ROOTED:
            raise RuntimeError("Forensic Mode requires a rooted device. No bypass or rooting is attempted.")

        self._emit(progress, "Forensic acquisition started.")
        self._emit(progress, "Creating raw dump on device with su-authorized dd...")
        dump = self._run_adb(
            ["-s", device.serial or "", "shell", "su", "-c", f"dd if=/dev/block/mmcblk0 of={self.DEVICE_DUMP_PATH}"],
            timeout_seconds=max(self.timeout_seconds, 600),
        )
        if dump.returncode != 0:
            raise RuntimeError((dump.stderr or dump.stdout or "Raw dump command failed.").strip())

        evidence_path = acquisition_dir / "dump.img"
        self._emit(progress, "Pulling dump.img to workstation...")
        pull = self._run_adb(
            ["-s", device.serial or "", "pull", self.DEVICE_DUMP_PATH, str(evidence_path)],
            timeout_seconds=max(self.timeout_seconds, 600),
        )
        if pull.returncode != 0:
            raise RuntimeError((pull.stderr or pull.stdout or "Pulling dump.img failed.").strip())

        self._emit(progress, "Forensic raw acquisition completed.")
        return AcquisitionResult(AcquisitionMode.FORENSIC, evidence_path, acquisition_dir, "Forensic acquisition completed.")

    def _build_logical_stream(
        self,
        workspace: Path,
        logical_dir: Path,
        evidence_path: Path,
        progress: ProgressCallback | None,
    ) -> bool:
        self._emit(progress, "Building logical evidence stream...")
        if not workspace.exists():
            self._emit(progress, "No logical evidence files extracted.")
            return False

        files = self._local_image_files(logical_dir, progress)
        if not files:
            self._emit(progress, "No logical evidence files extracted.")
            return False

        with evidence_path.open("wb") as evidence_file:
            for path in sorted(files):
                try:
                    evidence_file.write(path.read_bytes())
                    evidence_file.write(b"\n")
                except OSError as exc:
                    self._emit(progress, f"Skipped unreadable file {path.name}: {exc}")
        self._emit(progress, "Logical evidence stream ready.")
        self._emit(progress, f"Logical evidence stream ready: {evidence_path}")
        return True

    def _contains_files(self, folder: Path) -> bool:
        if not folder.exists():
            return False
        try:
            return any(path.is_file() for path in folder.rglob("*"))
        except OSError:
            return False

    def _local_image_files(self, logical_dir: Path, progress: ProgressCallback | None) -> list[Path]:
        search_roots = [logical_dir / "DCIM", logical_dir / "Pictures"]
        files: list[Path] = []
        for root in search_roots:
            files.extend(self._local_files(root, progress))
        return [path for path in files if self._is_supported_image(path)]

    def _local_files(self, logical_dir: Path, progress: ProgressCallback | None) -> list[Path]:
        if not logical_dir.exists():
            return []
        try:
            return [path for path in logical_dir.rglob("*") if path.is_file()]
        except OSError as exc:
            self._emit(progress, f"Skipped unreadable logical workspace entry: {exc}")
            return []

    def _run_adb(self, args: list[str], timeout_seconds: int | None = None) -> subprocess.CompletedProcess[str]:
        try:
            return subprocess.run(
                [self.adb_path, *args],
                capture_output=True,
                text=True,
                timeout=self.timeout_seconds if timeout_seconds is None else timeout_seconds,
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
            return subprocess.CompletedProcess([self.adb_path, *args], 1, "", str(exc))

    def _first_device(self, adb_devices_output: str) -> tuple[str | None, str | None]:
        for line in adb_devices_output.splitlines()[1:]:
            parts = line.strip().split()
            if len(parts) >= 2:
                return parts[0], parts[1]
        return None, None

    def _emit(self, progress: ProgressCallback | None, message: str) -> None:
        if progress:
            progress(message)
