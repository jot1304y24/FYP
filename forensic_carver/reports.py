from __future__ import annotations

import csv
import json
from html import escape
from pathlib import Path
from typing import Any, Protocol, Sequence, TypeAlias

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from .models import CarvedResult, CaseInfo, DeviceInfo, RecoveryTimelineEvent, ScanStats


ReportValue: TypeAlias = str | int | float | None
ReportRow: TypeAlias = dict[str, ReportValue]
TableData: TypeAlias = Sequence[Sequence[object]]


class ReportCanvas(Protocol):
    def saveState(self) -> None: ...
    def restoreState(self) -> None: ...
    def setFont(self, psfontname: str, size: float) -> None: ...
    def drawString(self, x: float, y: float, text: str) -> None: ...
    def drawRightString(self, x: float, y: float, text: str) -> None: ...
    def line(self, x1: float, y1: float, x2: float, y2: float) -> None: ...


class ReportDocument(Protocol):
    page: int


REPORT_FIELDS = [
    "filename",
    "type",
    "start_offset",
    "end_offset",
    "size",
    "confidence",
    "entropy",
    "sha256",
    "status",
    "reason",
]


def export_csv(
    results: list[CarvedResult],
    report_path: Path,
    case_info: CaseInfo | None = None,
    device_info: DeviceInfo | None = None,
    evidence_sha256: str = "",
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    with report_path.open("w", newline="", encoding="utf-8") as report_file:
        if case_info or device_info or evidence_sha256:
            report_file.write(f"# case_id,{'' if case_info is None else case_info.case_id}\n")
            report_file.write(f"# investigator,{'' if case_info is None else case_info.investigator_name}\n")
            report_file.write(f"# evidence_sha256,{evidence_sha256}\n")
            report_file.write(f"# device_model,{'' if device_info is None else device_info.model}\n")
            report_file.write(f"# android_version,{'' if device_info is None else device_info.android_version}\n")
        writer = csv.DictWriter(report_file, fieldnames=REPORT_FIELDS)
        writer.writeheader()
        for result in results:
            writer.writerow(_result_row(result))


def export_html(
    results: list[CarvedResult],
    report_path: Path,
    case_info: CaseInfo | None = None,
    device_info: DeviceInfo | None = None,
    evidence_sha256: str = "",
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    rows = "\n".join(_html_row(result) for result in results)
    html = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Forensic Carving Report</title>
  <style>
    body {{ font-family: Arial, sans-serif; margin: 2rem; color: #1f2937; }}
    h1 {{ color: #111827; }}
    table {{ border-collapse: collapse; width: 100%; }}
    th, td {{ border: 1px solid #d1d5db; padding: 0.5rem; text-align: left; }}
    th {{ background: #f3f4f6; }}
    .Valid {{ color: #047857; font-weight: bold; }}
    .Corrupted {{ color: #b45309; font-weight: bold; }}
    .Invalid {{ color: #b91c1c; font-weight: bold; }}
  </style>
</head>
<body>
  <h1>Forensic Carving Report</h1>
  <p>Signature-based JPEG/PNG carving report.</p>
  {_html_summary(case_info, device_info, evidence_sha256)}
  <table>
    <thead>
      <tr>
        <th>Filename</th><th>Type</th><th>Start Offset</th><th>End Offset</th>
        <th>Size</th><th>Confidence</th><th>Entropy</th><th>SHA256</th><th>Status</th><th>Reason</th>
      </tr>
    </thead>
    <tbody>
      {rows}
    </tbody>
  </table>
</body>
</html>
"""
    report_path.write_text(html, encoding="utf-8")


def timeline_rows(results: list[CarvedResult]) -> list[ReportRow]:
    rows: list[ReportRow] = []
    for order, result in enumerate(sorted(results, key=lambda item: item.start_offset), start=1):
        rows.append(
            {
                "order": order,
                "filename": result.filename,
                "type": result.file_type,
                "start_offset": result.start_offset,
                "end_offset": result.end_offset,
                "size": result.size,
                "confidence": result.confidence,
                "entropy": round(result.entropy_score, 3),
                "sha256": result.sha256,
                "status": result.status.value,
            }
        )
    return rows


def recovery_timeline_rows(events: list[RecoveryTimelineEvent]) -> list[ReportRow]:
    return [
        {
            "timestamp": event.timestamp,
            "candidate_id": event.candidate_id,
            "filename": event.filename,
            "offset": event.offset,
            "type": event.file_type,
            "status": event.status,
            "confidence": event.confidence,
        }
        for event in sorted(events, key=lambda item: item.timestamp)
    ]


def export_timeline_csv(
    results: list[CarvedResult],
    report_path: Path,
    events: list[RecoveryTimelineEvent] | None = None,
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    rows = recovery_timeline_rows(events) if events is not None else timeline_rows(results)
    fields = list(rows[0].keys()) if rows else ["order", "filename", "type", "start_offset", "end_offset", "size", "confidence", "entropy", "sha256", "status"]
    with report_path.open("w", newline="", encoding="utf-8") as report_file:
        writer = csv.DictWriter(report_file, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)


def export_timeline_json(
    results: list[CarvedResult],
    report_path: Path,
    events: list[RecoveryTimelineEvent] | None = None,
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    rows = recovery_timeline_rows(events) if events is not None else timeline_rows(results)
    report_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")


def export_pdf(
    results: list[CarvedResult],
    stats: ScanStats | None,
    report_path: Path,
    case_name: str = "Digital Image Carving Case",
    case_info: CaseInfo | None = None,
    device_info: DeviceInfo | None = None,
    evidence_sha256: str = "",
    timeline_events: list[RecoveryTimelineEvent] | None = None,
) -> None:
    report_path.parent.mkdir(parents=True, exist_ok=True)
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(
        str(report_path),
        pagesize=landscape(A4),
        rightMargin=28,
        leftMargin=28,
        topMargin=32,
        bottomMargin=28,
    )
    story: list[Any] = [
        Paragraph("FORENSIC IMAGE CARVING REPORT", styles["Title"]),
        Paragraph(case_name, styles["Heading2"]),
        Paragraph("Signature-based JPEG/PNG recovery from raw disk image or unallocated-space stream.", styles["BodyText"]),
        Spacer(1, 12),
    ]

    total = len(results)
    valid = sum(1 for result in results if result.status.value == "Valid")
    corrupted = sum(1 for result in results if result.status.value == "Corrupted")
    invalid = sum(1 for result in results if result.status.value == "Invalid")
    bytes_scanned = 0 if stats is None else stats.bytes_scanned

    summary_data: list[list[object]] = [
        ["Case Summary", ""],
        ["Case ID", "" if case_info is None else case_info.case_id],
        ["Investigator", "" if case_info is None else case_info.investigator_name],
        ["Acquisition Date/Time", "" if case_info is None else case_info.acquisition_datetime],
        ["Evidence filename", "" if case_info is None else case_info.evidence_filename],
        ["Evidence SHA256", evidence_sha256],
        ["Device", "" if device_info is None else f"{device_info.manufacturer} {device_info.model}".strip()],
        ["Android version", "" if device_info is None else device_info.android_version],
        ["Total bytes scanned", f"{bytes_scanned:,}"],
        ["Recovered candidates", str(total)],
        ["Valid / Corrupted / Invalid", f"{valid} / {corrupted} / {invalid}"],
    ]
    story.append(_styled_table(summary_data, [180, 340]))
    story.append(Spacer(1, 14))

    story.append(Paragraph("Recovery Timeline", styles["Heading2"]))
    timeline_data: list[list[object]] = [
        ["Order", "Filename", "Type", "Start Offset", "End Offset", "Confidence", "Status"]
    ]
    event_rows = recovery_timeline_rows(timeline_events) if timeline_events is not None else timeline_rows(results)
    if event_rows:
        for row in event_rows:
            timeline_data.append(
                [
                    row.get("order", row.get("timestamp", "-")),
                    row["filename"],
                    row["type"],
                    row.get("start_offset", row.get("offset", "")),
                    "" if row.get("end_offset") is None else row.get("end_offset", ""),
                    f"{row['confidence']}%",
                    row["status"],
                ]
            )
    else:
        timeline_data.append(["-", "No recovered artifacts", "-", "-", "-", "-", "-"])
    story.append(_styled_table(timeline_data, [45, 145, 55, 95, 95, 80, 90]))
    story.append(Spacer(1, 14))

    story.append(Paragraph("Per-File Forensic Metadata", styles["Heading2"]))
    metadata: list[list[object]] = [["Filename", "Type", "Start", "End", "Size", "Confidence", "Entropy", "SHA256", "Status"]]
    if results:
        for result in sorted(results, key=lambda item: item.start_offset):
            metadata.append(
                [
                    result.filename,
                    result.file_type,
                    result.start_offset,
                    "" if result.end_offset is None else result.end_offset,
                    result.size,
                    f"{result.confidence}%",
                    f"{result.entropy_score:.3f}",
                    result.sha256[:16],
                    result.status.value,
                ]
            )
    else:
        metadata.append(["No recovered artifacts", "-", "-", "-", "-", "-", "-", "-", "-"])
    story.append(_styled_table(metadata, [120, 45, 70, 70, 60, 70, 55, 120, 65]))
    document.build(story, onFirstPage=_page_header_footer, onLaterPages=_page_header_footer)


def _result_row(result: CarvedResult) -> ReportRow:
    return {
        "filename": result.filename,
        "type": result.file_type,
        "start_offset": result.start_offset,
        "end_offset": "" if result.end_offset is None else result.end_offset,
        "size": result.size,
        "confidence": result.confidence,
        "entropy": round(result.entropy_score, 3),
        "sha256": result.sha256,
        "status": result.status.value,
        "reason": result.reason,
    }


def _html_row(result: CarvedResult) -> str:
    row = _result_row(result)
    status = escape(str(row["status"]))
    return (
        "<tr>"
        f"<td>{escape(str(row['filename']))}</td>"
        f"<td>{escape(str(row['type']))}</td>"
        f"<td>{escape(str(row['start_offset']))}</td>"
        f"<td>{escape(str(row['end_offset']))}</td>"
        f"<td>{escape(str(row['size']))}</td>"
        f"<td>{escape(str(row['confidence']))}%</td>"
        f"<td>{escape(str(row['entropy']))}</td>"
        f"<td>{escape(str(row['sha256']))}</td>"
        f"<td class=\"{status}\">{status}</td>"
        f"<td>{escape(str(row['reason']))}</td>"
        "</tr>"
    )


def _html_summary(case_info: CaseInfo | None, device_info: DeviceInfo | None, evidence_sha256: str) -> str:
    if case_info is None and device_info is None and not evidence_sha256:
        return ""
    rows = [
        ("Case ID", "" if case_info is None else case_info.case_id),
        ("Investigator", "" if case_info is None else case_info.investigator_name),
        ("Case Description", "" if case_info is None else case_info.case_description),
        ("Acquisition Date/Time", "" if case_info is None else case_info.acquisition_datetime),
        ("Evidence Filename", "" if case_info is None else case_info.evidence_filename),
        ("Evidence SHA256", evidence_sha256),
        ("Manufacturer", "" if device_info is None else device_info.manufacturer),
        ("Model", "" if device_info is None else device_info.model),
        ("Android Version", "" if device_info is None else device_info.android_version),
        ("Root Status", "" if device_info is None else device_info.root_status),
    ]
    body = "".join(f"<tr><th>{escape(label)}</th><td>{escape(value)}</td></tr>" for label, value in rows)
    return f"<h2>Case and Device Information</h2><table>{body}</table>"


def _styled_table(data: TableData, column_widths: Sequence[int]) -> Table:
    table = Table([list(row) for row in data], colWidths=list(column_widths), repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1f2937")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#9ca3af")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f9fafb")]),
            ]
        )
    )
    return table


def _page_header_footer(canvas: ReportCanvas, document: ReportDocument) -> None:
    canvas.saveState()
    width, height = landscape(A4)
    canvas.setFont("Helvetica-Bold", 9)
    canvas.drawString(28, height - 20, "Forensic Image Recovery Tool")
    canvas.setFont("Helvetica", 8)
    canvas.drawRightString(width - 28, height - 20, "Educational Forensic Prototype")
    canvas.line(28, height - 25, width - 28, height - 25)
    canvas.setFont("Helvetica", 8)
    canvas.line(28, 22, width - 28, 22)
    canvas.drawString(28, 10, "Generated report: signature-based carving, entropy filtering, Pillow validation")
    canvas.drawRightString(width - 28, 10, f"Page {document.page}")
    canvas.restoreState()
