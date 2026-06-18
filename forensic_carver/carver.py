from __future__ import annotations

import time
import hashlib
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Iterator, Literal

from .entropy import LOW_ENTROPY_THRESHOLD, calculate_entropy, entropy_note
from .models import CarvedResult, ScanStats, ScanUpdate, ValidationStatus
from .validation import confidence_for, validate_image


JPEG_HEADER = b"\xff\xd8"
JPEG_FOOTER = b"\xff\xd9"
PNG_HEADER = b"\x89PNG\r\n\x1a\n"
PNG_FOOTER = b"IEND\xaeB`\x82"
SUPPORTED_EXTENSIONS = {".img", ".dd", ".bin"}
DEFAULT_CHUNK_SIZE = 1024 * 1024
MAX_CANDIDATE_SIZE = 100 * 1024 * 1024
OVERLAP_SIZE = max(len(PNG_HEADER), len(PNG_FOOTER), len(JPEG_HEADER), len(JPEG_FOOTER)) - 1

CancelCallback = Callable[[], bool]
EventType = Literal["signature", "candidate", "oversized"]


@dataclass
class PendingCandidate:
    candidate_id: int
    file_type: str
    start_offset: int
    data: bytearray = field(default_factory=bytearray)
    search_from: int = 0

    @property
    def footer(self) -> bytes:
        return JPEG_FOOTER if self.file_type == "jpg" else PNG_FOOTER

    def append(self, segment: bytes) -> None:
        self.data.extend(segment)

    def find_footer(self) -> int:
        footer_index = bytes(self.data).find(self.footer, self.search_from)
        self.search_from = max(0, len(self.data) - len(self.footer) + 1)
        return footer_index


@dataclass(frozen=True)
class ScanEvent:
    event_type: EventType
    candidate_id: int
    file_type: str
    start_offset: int
    image_bytes: bytes = b""


class DeepImageCarver:
    def __init__(self, chunk_size: int = DEFAULT_CHUNK_SIZE, max_candidate_size: int = MAX_CANDIDATE_SIZE):
        if chunk_size < 4096:
            raise ValueError("chunk_size must be at least 4096 bytes")
        self.chunk_size = chunk_size
        self.max_candidate_size = max_candidate_size

    def scan(
        self,
        input_path: Path,
        output_dir: Path,
        cancel_requested: CancelCallback | None = None,
    ) -> Iterator[ScanUpdate]:
        input_path = Path(input_path)
        output_dir = Path(output_dir)
        self._validate_input(input_path)
        output_dir.mkdir(parents=True, exist_ok=True)

        total_size = input_path.stat().st_size
        stats = ScanStats(total_size=total_size, current_file_size=total_size, state="Scanning")
        start_time = time.monotonic()
        results_count = 0
        next_candidate_id = 1
        carry = b""
        carry_offset = 0
        active_candidates: list[PendingCandidate] = []

        with input_path.open("rb") as raw_file:
            absolute_offset = 0
            while True:
                if cancel_requested and cancel_requested():
                    yield ScanUpdate(
                        self._stats(stats, start_time, stopped=True, state="Cancelled"),
                        log_messages=("Scan cancelled by user.",),
                        done=True,
                    )
                    return

                chunk = raw_file.read(self.chunk_size)
                if not chunk:
                    break

                buffer = carry + chunk
                buffer_offset = carry_offset
                scan_limit = max(0, len(buffer) - OVERLAP_SIZE)
                segment = buffer[:scan_limit]

                for event in self._process_segment(segment, buffer_offset, active_candidates, next_candidate_id):
                    if event.event_type == "signature":
                        stats = self._increment_signature(stats, event)
                        next_candidate_id = max(next_candidate_id, event.candidate_id + 1)
                        yield ScanUpdate(
                            self._stats(stats, start_time),
                            log_messages=(
                                f"{self._display_type(event.file_type)} signature found at 0x{event.start_offset:08X}",
                            ),
                        )
                    elif event.event_type == "candidate":
                        results_count += 1
                        result = self._process_candidate(
                            event.candidate_id,
                            event.file_type,
                            event.start_offset,
                            event.image_bytes,
                            output_dir,
                            results_count,
                        )
                        stats = self._apply_result(stats, result)
                        yield ScanUpdate(
                            self._stats(stats, start_time, state="Recovering"),
                            result=result,
                            log_messages=self._result_log_messages(result),
                        )
                    elif event.event_type == "oversized":
                        results_count += 1
                        result = self._oversized_result(
                            event.candidate_id,
                            event.file_type,
                            event.start_offset,
                            output_dir,
                            results_count,
                        )
                        stats = self._apply_result(stats, result)
                        yield ScanUpdate(
                            self._stats(stats, start_time, state="Recovering"),
                            result=result,
                            log_messages=self._result_log_messages(result),
                        )

                absolute_offset += len(chunk)
                bytes_scanned = min(total_size, absolute_offset)
                stats = replace(
                    stats,
                    bytes_scanned=bytes_scanned,
                    current_offset=max(0, bytes_scanned - 1),
                    current_file_size=total_size,
                    elapsed_seconds=time.monotonic() - start_time,
                    estimated_remaining_seconds=self._estimated_remaining(bytes_scanned, total_size, start_time),
                    state="Scanning",
                    stopped=False,
                )
                yield ScanUpdate(stats, log_messages=(f"Scanning offset 0x{stats.current_offset:08X}...",))

                carry = buffer[scan_limit:]
                carry_offset = buffer_offset + scan_limit

        for event in self._process_segment(carry, carry_offset, active_candidates, next_candidate_id):
            if event.event_type == "signature":
                stats = self._increment_signature(stats, event)
                next_candidate_id = max(next_candidate_id, event.candidate_id + 1)
                yield ScanUpdate(
                    self._stats(stats, start_time),
                    log_messages=(f"{self._display_type(event.file_type)} signature found at 0x{event.start_offset:08X}",),
                )
            elif event.event_type == "candidate":
                results_count += 1
                result = self._process_candidate(
                    event.candidate_id,
                    event.file_type,
                    event.start_offset,
                    event.image_bytes,
                    output_dir,
                    results_count,
                )
                stats = self._apply_result(stats, result)
                yield ScanUpdate(
                    self._stats(stats, start_time, state="Recovering"),
                    result=result,
                    log_messages=self._result_log_messages(result),
                )
            elif event.event_type == "oversized":
                results_count += 1
                result = self._oversized_result(
                    event.candidate_id,
                    event.file_type,
                    event.start_offset,
                    output_dir,
                    results_count,
                )
                stats = self._apply_result(stats, result)
                yield ScanUpdate(
                    self._stats(stats, start_time, state="Recovering"),
                    result=result,
                    log_messages=self._result_log_messages(result),
                )

        for candidate in list(active_candidates):
            results_count += 1
            result = self._incomplete_result(candidate, output_dir, results_count)
            stats = self._apply_result(stats, result)
            yield ScanUpdate(
                self._stats(stats, start_time, state="Recovering"),
                result=result,
                log_messages=self._result_log_messages(result),
            )

        yield ScanUpdate(self._stats(stats, start_time, state="Completed"), done=True)

    def _process_segment(
        self,
        segment: bytes,
        segment_offset: int,
        active_candidates: list[PendingCandidate],
        next_candidate_id: int,
    ) -> Iterator[ScanEvent]:
        completed_ids: set[int] = set()

        for candidate in list(active_candidates):
            candidate.append(segment)
            footer_index = candidate.find_footer()
            if footer_index != -1:
                end_index = footer_index + len(candidate.footer)
                completed_ids.add(candidate.candidate_id)
                yield ScanEvent(
                    "candidate",
                    candidate.candidate_id,
                    candidate.file_type,
                    candidate.start_offset,
                    bytes(candidate.data[:end_index]),
                )
            elif len(candidate.data) > self.max_candidate_size:
                completed_ids.add(candidate.candidate_id)
                yield ScanEvent("oversized", candidate.candidate_id, candidate.file_type, candidate.start_offset)

        if completed_ids:
            active_candidates[:] = [
                candidate for candidate in active_candidates if candidate.candidate_id not in completed_ids
            ]

        for relative_offset, file_type in self._signature_hits(segment):
            absolute_offset = segment_offset + relative_offset
            candidate = PendingCandidate(next_candidate_id, file_type, absolute_offset)
            candidate.append(segment[relative_offset:])
            yield ScanEvent("signature", candidate.candidate_id, file_type, absolute_offset)
            next_candidate_id += 1

            footer_index = candidate.find_footer()
            if footer_index != -1:
                end_index = footer_index + len(candidate.footer)
                yield ScanEvent(
                    "candidate",
                    candidate.candidate_id,
                    candidate.file_type,
                    candidate.start_offset,
                    bytes(candidate.data[:end_index]),
                )
            elif len(candidate.data) > self.max_candidate_size:
                yield ScanEvent("oversized", candidate.candidate_id, candidate.file_type, candidate.start_offset)
            else:
                active_candidates.append(candidate)

    def _signature_hits(self, segment: bytes) -> list[tuple[int, str]]:
        hits: list[tuple[int, str]] = []
        position = 0
        while True:
            index = segment.find(JPEG_HEADER, position)
            if index == -1:
                break
            hits.append((index, "jpg"))
            position = index + 1

        position = 0
        while True:
            index = segment.find(PNG_HEADER, position)
            if index == -1:
                break
            hits.append((index, "png"))
            position = index + 1

        return sorted(hits, key=lambda hit: hit[0])

    def _process_candidate(
        self,
        candidate_id: int,
        file_type: str,
        start_offset: int,
        image_bytes: bytes,
        output_dir: Path,
        index: int,
    ) -> CarvedResult:
        entropy_score = calculate_entropy(image_bytes)
        status, reason = validate_image(image_bytes)
        if entropy_score < LOW_ENTROPY_THRESHOLD and status is not ValidationStatus.VALID:
            status = ValidationStatus.INVALID
            reason = f"{reason}; rejected by entropy filter ({entropy_note(entropy_score)})"

        has_footer = image_bytes.endswith(JPEG_FOOTER if file_type == "jpg" else PNG_FOOTER)
        confidence = confidence_for(status, has_footer, entropy_score)
        end_offset = start_offset + len(image_bytes) - 1

        output_path = None
        filename = f"candidate_{index:04d}.{file_type}"
        if status in {ValidationStatus.VALID, ValidationStatus.CORRUPTED}:
            filename = f"recovered_{index:04d}.{file_type}"
            output_path = output_dir / filename
            output_path.write_bytes(image_bytes)

        return CarvedResult(
            candidate_id=candidate_id,
            index=index,
            filename=filename,
            file_type=file_type.upper(),
            start_offset=start_offset,
            end_offset=end_offset,
            size=len(image_bytes),
            confidence=confidence,
            entropy_score=entropy_score,
            status=status,
            output_path=output_path,
            reason=reason,
            sha256=hashlib.sha256(image_bytes).hexdigest(),
        )

    def _incomplete_result(self, candidate: PendingCandidate, output_dir: Path, index: int) -> CarvedResult:
        file_type = candidate.file_type
        image_bytes = bytes(candidate.data)
        entropy_score = calculate_entropy(image_bytes)
        status, reason = validate_image(image_bytes)
        if status is ValidationStatus.VALID:
            status = ValidationStatus.CORRUPTED
            reason = "missing footer; image data is partially decodable"
        elif status is ValidationStatus.INVALID:
            reason = "missing footer; false positive or incomplete image"
        if entropy_score < LOW_ENTROPY_THRESHOLD:
            status = ValidationStatus.INVALID
            reason = f"{reason}; rejected by entropy filter ({entropy_note(entropy_score)})"

        confidence = confidence_for(status, has_footer=False, entropy_score=entropy_score)
        output_path = None
        filename = f"candidate_{index:04d}.{file_type}"
        if status is ValidationStatus.CORRUPTED:
            filename = f"recovered_{index:04d}.{file_type}"
            output_path = output_dir / filename
            output_path.write_bytes(image_bytes)

        return CarvedResult(
            candidate_id=candidate.candidate_id,
            index=index,
            filename=filename,
            file_type=file_type.upper(),
            start_offset=candidate.start_offset,
            end_offset=None,
            size=len(image_bytes),
            confidence=confidence,
            entropy_score=entropy_score,
            status=status,
            output_path=output_path,
            reason=reason,
            sha256=hashlib.sha256(image_bytes).hexdigest(),
        )

    def _oversized_result(
        self,
        candidate_id: int,
        file_type: str,
        start_offset: int,
        output_dir: Path,
        index: int,
    ) -> CarvedResult:
        return CarvedResult(
            candidate_id=candidate_id,
            index=index,
            filename=f"candidate_{index:04d}.{file_type}",
            file_type=file_type.upper(),
            start_offset=start_offset,
            end_offset=None,
            size=0,
            confidence=30,
            entropy_score=0.0,
            status=ValidationStatus.INVALID,
            output_path=None,
            reason=f"candidate exceeded {self.max_candidate_size} byte safety limit",
            sha256="",
        )

    def _validate_input(self, input_path: Path) -> None:
        if not input_path.exists():
            raise FileNotFoundError(input_path)
        if input_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            supported = ", ".join(sorted(SUPPORTED_EXTENSIONS))
            raise ValueError(f"input must be a raw forensic image ({supported})")
        if not input_path.is_file():
            raise ValueError("input must be a raw disk image file")

    def _stats(
        self,
        stats: ScanStats,
        start_time: float,
        stopped: bool = False,
        state: str | None = None,
    ) -> ScanStats:
        return replace(
            stats,
            elapsed_seconds=time.monotonic() - start_time,
            estimated_remaining_seconds=self._estimated_remaining(stats.bytes_scanned, stats.total_size, start_time),
            state=state or ("Cancelled" if stopped else stats.state),
            stopped=stopped,
        )

    def _increment_signature(self, stats: ScanStats, event: ScanEvent) -> ScanStats:
        return replace(
            stats,
            signatures_found=stats.signatures_found + 1,
            current_offset=event.start_offset,
            current_signature_type=self._display_type(event.file_type),
            current_candidate_id=event.candidate_id,
            state="Scanning",
        )

    def _apply_result(self, stats: ScanStats, result: CarvedResult) -> ScanStats:
        return replace(
            stats,
            valid_recoveries=stats.valid_recoveries + (1 if result.status is ValidationStatus.VALID else 0),
            corrupted_candidates=stats.corrupted_candidates + (1 if result.status is ValidationStatus.CORRUPTED else 0),
            invalid_candidates=stats.invalid_candidates + (1 if result.status is ValidationStatus.INVALID else 0),
            current_offset=result.start_offset,
            current_signature_type=self._display_type(result.file_type),
            current_candidate_id=result.candidate_id,
            state="Recovering",
        )

    def _estimated_remaining(self, bytes_scanned: int, total_size: int, start_time: float) -> float | None:
        if bytes_scanned <= 0 or total_size <= 0:
            return None
        elapsed = time.monotonic() - start_time
        rate = bytes_scanned / max(elapsed, 0.001)
        remaining = max(0, total_size - bytes_scanned)
        return remaining / rate if rate > 0 else None

    def _result_log_messages(self, result: CarvedResult) -> tuple[str, ...]:
        return (
            f"Candidate #{result.candidate_id} recovered",
            f"Entropy score: {result.entropy_score:.2f}",
            f"Validation status: {result.status.value}",
        )

    def _display_type(self, file_type: str) -> str:
        return "JPEG" if file_type.lower() in {"jpg", "jpeg"} else file_type.upper()
