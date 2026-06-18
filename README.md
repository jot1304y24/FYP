# Deep Carving GUI Forensic Image Recovery Tool

Python 3.11 desktop forensic prototype for recovering JPEG and PNG images from raw `.img`, `.dd`, and `.bin` byte streams. The tool is designed for academic digital forensics demonstrations where unallocated space is treated as a raw binary stream.

## Current Status

- Core carving engine implemented.
- Tkinter forensic dashboard implemented.
- Safe Android device awareness implemented.
- Android acquisition pipeline implemented.
- Multi-candidate carving implemented.
- Entropy-based false-positive filtering implemented.
- Hex preview, timeline export, and PDF reporting implemented.
- Pylance warnings reported during development have been cleaned up.
- Test suite passes: `16/16`.

## Key Features

- Reads raw forensic images in chunked binary mode.
- Detects JPEG signatures: `FF D8 ... FF D9`.
- Detects PNG signatures: `89 50 4E 47 ... 49 45 4E 44 AE 42 60 82`.
- Tracks every detected candidate with a unique candidate ID.
- Supports multiple simultaneous candidates in the same scan.
- Records forensic metadata: start offset, end offset, size, type, status, entropy, and confidence.
- Uses Pillow validation to classify candidates as `Valid`, `Corrupted`, or `Invalid`.
- Uses entropy scoring to reduce false positives.
- Shows recovered image previews and raw hex inspection in the GUI.
- Exports CSV, HTML, PDF, timeline CSV, and timeline JSON reports.
- Detects connected Android devices through ADB when available.
- Checks root status with `adb shell su -c id`.
- Keeps Forensic Mode disabled unless root is confirmed.
- Supports Logical Mode acquisition from accessible Android media folders.
- Supports root-gated Forensic Mode raw dump acquisition.
- Supports one-click `Acquire & Scan` workflow.
- Displays real-time forensic workflow logs in the GUI.

## What It Does Not Do

- Does not extract raw disk images unless Forensic Mode is root-confirmed and explicitly requested.
- Does not bypass Android security.
- Does not root devices or enable USB debugging.
- Does not modify Android system settings.
- Does not run exploits or hacking/bypass routines.
- Does not parse Android filesystems such as ext4 or F2FS.
- Does not scan folders as a normal file recovery tool.
- Does not recover videos, audio, documents, or fragmented images.
- Does not force reconstruction when image footers are missing.

## Project Structure

- `app.py` starts the desktop application.
- `forensic_carver/carver.py` contains the raw carving engine.
- `forensic_carver/validation.py` validates carved images with Pillow.
- `forensic_carver/entropy.py` calculates entropy scores.
- `forensic_carver/reports.py` exports forensic reports.
- `forensic_carver/adb_manager.py` checks safe ADB device/root status.
- `forensic_carver/acquisition_manager.py` performs safe ADB acquisition workflows.
- `forensic_carver/gui.py` contains the Tkinter dashboard.
- `tests/test_carver.py` contains carving/report tests.
- `tests/test_adb_manager.py` contains mocked ADB awareness tests.
- `tests/test_acquisition_manager.py` contains mocked acquisition workflow tests.

## Run the App

Using normal Python:

```powershell
python app.py
```

Using the bundled Codex Python runtime:

```powershell
C:\Users\saleh\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe C:\Users\saleh\Documents\kif\app.py
```

## GUI Workflow

1. Optional: click `Detect Device` to detect an Android device through ADB.
2. Use `Logical Mode` by default for file-based raw image carving.
3. `Forensic Mode` becomes selectable only when root is confirmed.
4. Select a raw forensic input file: `.img`, `.dd`, or `.bin`.
5. Select an output folder for recovered files.
6. Click `Start Scan`.
7. Review scan statistics and recovered candidates.
8. Select a result to view image preview, metadata, and hex bytes.
9. Export reports using PDF, CSV, HTML, or timeline export buttons.

## Acquisition Workflow

- `Acquire Evidence` performs acquisition only and sets the acquired evidence path as the scan input.
- `Acquire & Scan` performs acquisition and automatically starts the carving engine.
- Logical Mode runs authorized ADB pulls from accessible media folders:
  - `/sdcard/DCIM`
  - `/sdcard/Pictures`
  - `/sdcard/Download`
  - `/sdcard/Downloads`
- Logical Mode stores pulled files under `temp_acquisition/logical`.
- Logical Mode builds `temp_acquisition/logical_acquisition.bin` so the existing raw carving engine can scan it.
- Forensic Mode is available only after root is confirmed.
- Forensic Mode runs `adb shell su -c "dd if=/dev/block/mmcblk0 of=/sdcard/dump.img"`.
- Forensic Mode pulls `dump.img` to `temp_acquisition/dump.img` and uses it as carving input.

## Device Awareness Mode

- `Detect Device` uses ADB only to list connected devices and check root status.
- Root detection command: `adb shell su -c id`.
- Device states shown in the GUI: connected, not connected, ADB missing, or check error.
- Root states shown in the GUI: rooted, not rooted, or unknown.
- Logical Mode remains available without a connected phone or root access.
- Forensic Mode is enabled only when root is confirmed.
- This version performs acquisition only after the user requests it and never performs bypass operations.

## Updated Architecture

```text
Android Device
    ↓
ADB Interface
    ↓
Acquisition Manager
    ↓
Logical Mode or Root-Gated Forensic Mode
    ↓
Evidence Dataset (.bin or .img)
    ↓
Deep Carving Engine
    ↓
Validation + Entropy Filtering
    ↓
Reports + GUI Visualization
```

## Report Outputs

- PDF forensic report with case summary, scan counts, recovery timeline, and per-file metadata.
- CSV/HTML report with recovered candidate details.
- Timeline CSV/JSON sorted by start offset.
- Per-file metadata includes filename, type, offsets, size, confidence, entropy, and validation status.

## Run Tests

Using normal Python:

```powershell
python -m unittest discover -s tests -v
```

Using the bundled Codex Python runtime:

```powershell
C:\Users\saleh\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe -m unittest discover -s tests -v
```

Expected result:

```text
Ran 16 tests
OK
```

## Notes for Academic Demo

- Use synthetic `.bin` files or extracted unallocated-space dumps for testing.
- Valid recovered files are saved as `recovered_0001.jpg`, `recovered_0002.png`, and so on.
- Invalid false-positive candidates are reported but not saved as recovered images.
- Corrupted candidates may be saved only when partially decodable and clearly marked as corrupted.
