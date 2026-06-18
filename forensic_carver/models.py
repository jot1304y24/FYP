from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from pathlib import Path


class ValidationStatus(str, Enum):
    VALID = "Valid"
    CORRUPTED = "Corrupted"
    INVALID = "Invalid"


@dataclass(frozen=True)
class CarvedResult:
    candidate_id: int
    index: int
    filename: str
    file_type: str
    start_offset: int
    end_offset: int | None
    size: int
    confidence: int
    entropy_score: float
    status: ValidationStatus
    output_path: Path | None
    reason: str
    sha256: str = ""


@dataclass(frozen=True)
class CaseInfo:
    case_id: str = ""
    investigator_name: str = ""
    case_description: str = ""
    acquisition_datetime: str = ""
    evidence_filename: str = ""
    device_model: str = ""
    android_version: str = ""


@dataclass(frozen=True)
class DeviceInfo:
    manufacturer: str = ""
    model: str = ""
    android_version: str = ""
    serial_number: str = ""
    sdk_version: str = ""
    root_status: str = "Unknown"
    brand: str = ""
    device_codename: str = ""
    connected: bool = False


@dataclass(frozen=True)
class RecoveryTimelineEvent:
    timestamp: str
    candidate_id: int
    filename: str
    offset: int
    file_type: str
    status: str
    confidence: int


@dataclass(frozen=True)
class ScanStats:
    total_size: int
    bytes_scanned: int = 0
    files_scanned: int = 1
    signatures_found: int = 0
    valid_recoveries: int = 0
    corrupted_candidates: int = 0
    invalid_candidates: int = 0
    current_offset: int = 0
    current_file_size: int = 0
    current_signature_type: str = "-"
    current_candidate_id: int = 0
    elapsed_seconds: float = 0.0
    estimated_remaining_seconds: float | None = None
    state: str = "Idle"
    stopped: bool = False


@dataclass(frozen=True)
class ScanUpdate:
    stats: ScanStats
    result: CarvedResult | None = None
    log_messages: tuple[str, ...] = ()
    done: bool = False
