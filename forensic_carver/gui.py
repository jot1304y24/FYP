from __future__ import annotations

import queue
import threading
import hashlib
from datetime import datetime
from pathlib import Path
from typing import Callable, Protocol, cast
from tkinter import (
    BOTH,
    DISABLED,
    END,
    LEFT,
    NORMAL,
    RIGHT,
    Text,
    VERTICAL,
    W,
    X,
    filedialog,
    messagebox,
    StringVar,
    Tk,
)
from tkinter import ttk

from PIL import Image, ImageTk

from .adb_manager import RootStatus
from .acquisition_manager import AcquisitionManager, AcquisitionMode, AcquisitionResult, AndroidDeviceInfo
from .carver import DEFAULT_CHUNK_SIZE, DeepImageCarver, SUPPORTED_EXTENSIONS
from .models import CarvedResult, CaseInfo, DeviceInfo, RecoveryTimelineEvent, ScanStats, ScanUpdate
from .reports import export_csv, export_html, export_pdf, export_timeline_csv, export_timeline_json


class PaneAdder(Protocol):
    def __call__(self, child: ttk.Frame, *, weight: int = 0) -> None: ...


AcquisitionQueueItem = str | Exception | tuple[str, AcquisitionResult]


class ForensicCarverApp:
    def __init__(self, root: Tk):
        self.root = root
        self.root.title("Deep Carving Forensic Image Recovery Tool")
        self.root.geometry("1280x820")
        self.root.minsize(980, 640)

        self.input_path = StringVar()
        self.output_dir = StringVar()
        self.device_status_text = StringVar(value="Not checked")
        self.root_status_text = StringVar(value="Unknown")
        self.device_message_text = StringVar(value="Logical Mode is available without root.")
        self.operation_mode = StringVar(value="Logical Mode")
        self.status_text = StringVar(value="Ready. Select a raw .img, .dd, or .bin input.")
        self.progress_text = StringVar(value="0%")
        now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.case_values: dict[str, StringVar] = {
            "case_id": StringVar(),
            "investigator_name": StringVar(),
            "case_description": StringVar(),
            "acquisition_datetime": StringVar(value=now),
            "evidence_filename": StringVar(),
            "device_model": StringVar(),
            "android_version": StringVar(),
        }
        self.device_values: dict[str, StringVar] = {
            "manufacturer": StringVar(value="-"),
            "model": StringVar(value="-"),
            "android_version": StringVar(value="-"),
            "serial_number": StringVar(value="-"),
            "sdk_version": StringVar(value="-"),
            "root_status": StringVar(value="Unknown"),
            "brand": StringVar(value="-"),
            "device_codename": StringVar(value="-"),
            "connected": StringVar(value="Device disconnected"),
        }
        self.evidence_sha256 = StringVar(value="-")
        self.selected_image_sha256 = StringVar(value="-")
        self.search_text = StringVar()
        self.status_filter = StringVar(value="All")
        self.type_filter = StringVar(value="All")
        self.confidence_filter = StringVar(value="All")
        self.stats_values: dict[str, StringVar] = {
            "state": StringVar(value="Idle"),
            "bytes": StringVar(value="0 / 0"),
            "files": StringVar(value="0"),
            "signatures": StringVar(value="0"),
            "valid": StringVar(value="0"),
            "corrupted": StringVar(value="0"),
            "invalid": StringVar(value="0"),
            "offset": StringVar(value="0x00000000"),
            "file_size": StringVar(value="0"),
            "signature": StringVar(value="-"),
            "candidate": StringVar(value="-"),
            "elapsed": StringVar(value="00:00:00"),
            "remaining": StringVar(value="-"),
            "jpg_count": StringVar(value="0"),
            "png_count": StringVar(value="0"),
            "average_entropy": StringVar(value="0.000"),
            "highest_confidence": StringVar(value="0%"),
            "recovered_bytes": StringVar(value="0"),
        }
        self.metadata_values: dict[str, StringVar] = {
            "filename": StringVar(value="-"),
            "type": StringVar(value="-"),
            "offset": StringVar(value="-"),
            "size": StringVar(value="-"),
            "confidence": StringVar(value="-"),
            "status": StringVar(value="-"),
            "reason": StringVar(value="-"),
            "entropy": StringVar(value="-"),
            "sha256": StringVar(value="-"),
        }

        self.results: list[CarvedResult] = []
        self.timeline_events: list[RecoveryTimelineEvent] = []
        self.result_by_item: dict[str, CarvedResult] = {}
        self.gallery_by_item: dict[str, CarvedResult] = {}
        self.gallery_images: dict[str, ImageTk.PhotoImage] = {}
        self.result_queue: queue.Queue[ScanUpdate | Exception] = queue.Queue()
        self.device_queue: queue.Queue[AndroidDeviceInfo | Exception] = queue.Queue()
        self.acquisition_queue: queue.Queue[AcquisitionQueueItem] = queue.Queue()
        self.acquisition_manager = AcquisitionManager()
        self.last_stats: ScanStats | None = None
        self.last_device_info: AndroidDeviceInfo | None = None
        self.device_info = DeviceInfo()
        self.acquisition_running = False
        self.stop_event = threading.Event()
        self.worker: threading.Thread | None = None
        self.preview_image: ImageTk.PhotoImage | None = None

        self._build_layout()
        self._set_running(False)

    def _build_layout(self) -> None:
        outer = ttk.Frame(self.root, padding=12)
        outer.pack(fill=BOTH, expand=True)

        title = ttk.Label(outer, text="Deep Carving Forensic Image Recovery Tool", font=("Segoe UI", 16, "bold"))
        title.pack(anchor=W)
        subtitle = ttk.Label(
            outer,
            text="Signature-based JPEG/PNG carving from raw .img, .dd, and .bin byte streams",
            foreground="#4b5563",
        )
        subtitle.pack(anchor=W, pady=(0, 12))

        self._build_input_panel(outer)

        top_row = ttk.Frame(outer)
        top_row.pack(fill=X, pady=(10, 0))
        case_column = ttk.Frame(top_row)
        device_column = ttk.Frame(top_row)
        case_column.pack(side=LEFT, fill=BOTH, expand=True, padx=(0, 6))
        device_column.pack(side=LEFT, fill=BOTH, expand=True, padx=(6, 0))
        self._build_case_panel(case_column)
        self._build_device_panel(device_column)

        self._build_log_panel(outer)
        self._build_progress_panel(outer)

        main = ttk.PanedWindow(outer, orient="horizontal")
        main.pack(fill=BOTH, expand=True, pady=(10, 0))

        left_panel = ttk.Frame(main)
        right_panel = ttk.Frame(main)
        add_pane = cast(PaneAdder, getattr(main, "add"))
        add_pane(left_panel, weight=3)
        add_pane(right_panel, weight=2)

        self._build_results_panel(left_panel)
        self._build_gallery_panel(left_panel)
        self._build_preview_panel(right_panel)
        self._build_metadata_panel(right_panel)
        self._build_hash_panel(right_panel)
        self._build_hex_panel(right_panel)

    def _build_case_panel(self, parent: ttk.Frame) -> None:
        panel = ttk.LabelFrame(parent, text="Case Information")
        panel.pack(fill=BOTH, expand=True)
        fields = [
            ("Case ID", "case_id"),
            ("Investigator Name", "investigator_name"),
            ("Case Description", "case_description"),
            ("Acquisition Date/Time", "acquisition_datetime"),
            ("Evidence Filename", "evidence_filename"),
            ("Device Model", "device_model"),
            ("Android Version", "android_version"),
        ]
        for index, (label, key) in enumerate(fields):
            row = index // 2
            column = (index % 2) * 2
            ttk.Label(panel, text=label, foreground="#6b7280").grid(row=row, column=column, sticky=W, padx=8, pady=4)
            ttk.Entry(panel, textvariable=self.case_values[key], width=22).grid(
                row=row, column=column + 1, sticky="ew", padx=(0, 8), pady=4
            )
            panel.columnconfigure(column + 1, weight=1)

    def _build_input_panel(self, parent: ttk.Frame) -> None:
        panel = ttk.LabelFrame(parent, text="Forensic Input")
        panel.pack(fill=X)

        input_row = ttk.Frame(panel, padding=8)
        input_row.pack(fill=X)
        ttk.Label(input_row, text="Raw disk image").pack(side=LEFT)
        ttk.Entry(input_row, textvariable=self.input_path).pack(side=LEFT, fill=X, expand=True, padx=8)
        ttk.Button(input_row, text="Browse", command=self.choose_input).pack(side=RIGHT)

        output_row = ttk.Frame(panel, padding=(8, 0, 8, 8))
        output_row.pack(fill=X)
        ttk.Label(output_row, text="Output folder").pack(side=LEFT)
        ttk.Entry(output_row, textvariable=self.output_dir).pack(side=LEFT, fill=X, expand=True, padx=8)
        ttk.Button(output_row, text="Browse", command=self.choose_output).pack(side=RIGHT)

        controls = ttk.Frame(panel, padding=(8, 0, 8, 8))
        controls.pack(fill=X)
        self.start_button = ttk.Button(controls, text="Start Scan", command=self.start_scan)
        self.start_button.pack(side=LEFT)
        self.stop_button = ttk.Button(controls, text="Cancel Scan", command=self.stop_scan)
        self.stop_button.pack(side=LEFT, padx=8)
        self.pdf_button = ttk.Button(controls, text="Export PDF", command=self.export_pdf_report)
        self.pdf_button.pack(side=RIGHT)
        self.csv_button = ttk.Button(controls, text="Export CSV", command=self.export_csv_report)
        self.csv_button.pack(side=RIGHT)
        self.html_button = ttk.Button(controls, text="Export HTML", command=self.export_html_report)
        self.html_button.pack(side=RIGHT, padx=8)
        self.timeline_button = ttk.Button(controls, text="Export Timeline", command=self.export_timeline_reports)
        self.timeline_button.pack(side=RIGHT, padx=8)

    def _build_device_panel(self, parent: ttk.Frame) -> None:
        panel = ttk.LabelFrame(parent, text="Android Device Acquisition Panel")
        panel.pack(fill=BOTH, expand=True)

        status_row = ttk.Frame(panel, padding=8)
        status_row.pack(fill=X)
        ttk.Label(status_row, text="Device status", foreground="#6b7280").grid(row=0, column=0, sticky=W, padx=(0, 8))
        ttk.Label(status_row, textvariable=self.device_status_text, font=("Segoe UI", 10, "bold")).grid(
            row=0, column=1, sticky=W, padx=(0, 24)
        )
        ttk.Label(status_row, text="Root status", foreground="#6b7280").grid(row=0, column=2, sticky=W, padx=(0, 8))
        ttk.Label(status_row, textvariable=self.root_status_text, font=("Segoe UI", 10, "bold")).grid(
            row=0, column=3, sticky=W, padx=(0, 24)
        )
        self.check_device_button = ttk.Button(status_row, text="Detect Device", command=self.check_device)
        self.check_device_button.grid(row=0, column=4, sticky=W)
        status_row.columnconfigure(5, weight=1)

        mode_row = ttk.Frame(panel, padding=(8, 0, 8, 8))
        mode_row.pack(fill=X)
        ttk.Label(mode_row, text="Operational mode", foreground="#6b7280").pack(side=LEFT, padx=(0, 8))
        self.logical_mode_radio = ttk.Radiobutton(
            mode_row,
            text="Logical Mode",
            variable=self.operation_mode,
            value="Logical Mode",
        )
        self.logical_mode_radio.pack(side=LEFT)
        self.forensic_mode_radio = ttk.Radiobutton(
            mode_row,
            text="Forensic Mode",
            variable=self.operation_mode,
            value="Forensic Mode",
        )
        self.forensic_mode_radio.pack(side=LEFT, padx=(12, 0))
        self.forensic_mode_radio.configure(state=DISABLED)
        ttk.Label(mode_row, textvariable=self.device_message_text, foreground="#374151").pack(side=LEFT, padx=16)

        actions = ttk.Frame(panel, padding=(8, 0, 8, 8))
        actions.pack(fill=X)
        self.acquire_button = ttk.Button(actions, text="Acquire Evidence", command=self.acquire_evidence)
        self.acquire_button.pack(side=LEFT)
        self.acquire_scan_button = ttk.Button(actions, text="Acquire & Scan", command=self.acquire_and_scan)
        self.acquire_scan_button.pack(side=LEFT, padx=8)

        info = ttk.Frame(panel, padding=(8, 0, 8, 8))
        info.pack(fill=X)
        for index, (label, key) in enumerate(
            [
                ("Connection", "connected"),
                ("Manufacturer", "manufacturer"),
                ("Model", "model"),
                ("Android", "android_version"),
                ("SDK", "sdk_version"),
                ("Serial", "serial_number"),
                ("Brand", "brand"),
                ("Codename", "device_codename"),
            ]
        ):
            ttk.Label(info, text=label, foreground="#6b7280").grid(row=index // 2, column=(index % 2) * 2, sticky=W, padx=8, pady=2)
            ttk.Label(info, textvariable=self.device_values[key], font=("Segoe UI", 9, "bold")).grid(
                row=index // 2, column=(index % 2) * 2 + 1, sticky=W, padx=(0, 12), pady=2
            )

    def _build_progress_panel(self, parent: ttk.Frame) -> None:
        panel = ttk.LabelFrame(parent, text="Scan Dashboard")
        panel.pack(fill=X, pady=(10, 0))

        progress_row = ttk.Frame(panel, padding=8)
        progress_row.pack(fill=X)
        self.progress = ttk.Progressbar(progress_row, maximum=100)
        self.progress.pack(side=LEFT, fill=X, expand=True)
        ttk.Label(progress_row, textvariable=self.progress_text, width=8).pack(side=RIGHT, padx=(8, 0))

        stats = ttk.Frame(panel, padding=(8, 0, 8, 8))
        stats.pack(fill=X)
        self._stat_label(stats, "Current State", "state", 0, 0)
        self._stat_label(stats, "Files scanned", "files", 0, 1)
        self._stat_label(stats, "Candidates found", "signatures", 0, 2)
        self._stat_label(stats, "Valid", "valid", 0, 3)
        self._stat_label(stats, "Corrupted", "corrupted", 0, 4)
        self._stat_label(stats, "Invalid", "invalid", 0, 5)
        self._stat_label(stats, "Current Offset", "offset", 1, 0)
        self._stat_label(stats, "Current file size", "file_size", 1, 1)
        self._stat_label(stats, "Current Signature", "signature", 1, 2)
        self._stat_label(stats, "Current Candidate", "candidate", 1, 3)
        self._stat_label(stats, "Bytes processed", "bytes", 1, 4)
        self._stat_label(stats, "Elapsed Time", "elapsed", 1, 5)
        self._stat_label(stats, "Estimated Remaining", "remaining", 1, 6)
        self._stat_label(stats, "JPEG count", "jpg_count", 2, 0)
        self._stat_label(stats, "PNG count", "png_count", 2, 1)
        self._stat_label(stats, "Average entropy", "average_entropy", 2, 2)
        self._stat_label(stats, "Highest confidence", "highest_confidence", 2, 3)
        self._stat_label(stats, "Recovered bytes", "recovered_bytes", 2, 4)

        ttk.Label(panel, textvariable=self.status_text, foreground="#374151", padding=(8, 0, 8, 8)).pack(anchor=W)

    def _build_log_panel(self, parent: ttk.Frame) -> None:
        panel = ttk.LabelFrame(parent, text="Live Forensic Log / Current Activity")
        panel.pack(fill=X, pady=(10, 0))
        self.log_text = Text(panel, height=6, wrap="word", font=("Consolas", 9))
        scrollbar = ttk.Scrollbar(panel, orient=VERTICAL, command=self._scroll_log_y)
        self.log_text.configure(yscrollcommand=scrollbar.set, state=DISABLED)
        self.log_text.pack(side=LEFT, fill=X, expand=True, padx=(8, 0), pady=8)
        scrollbar.pack(side=RIGHT, fill="y", padx=(0, 8), pady=8)
        self._append_log("Ready. Use authorized ADB access only; no bypass or rooting actions are performed.")

    def _stat_label(self, parent: ttk.Frame, label: str, key: str, row: int, column: int) -> None:
        cell = ttk.Frame(parent)
        cell.grid(row=row, column=column, sticky="ew", padx=(0, 16), pady=(0, 8))
        parent.columnconfigure(column, weight=1)
        ttk.Label(cell, text=label, foreground="#6b7280").pack(anchor=W)
        ttk.Label(cell, textvariable=self.stats_values[key], font=("Segoe UI", 10, "bold")).pack(anchor=W)

    def _build_results_panel(self, parent: ttk.Frame) -> None:
        frame = ttk.LabelFrame(parent, text="Recovered Candidates")
        frame.pack(fill=BOTH, expand=True)

        filters = ttk.Frame(frame, padding=6)
        filters.pack(fill=X)
        ttk.Label(filters, text="Search").pack(side=LEFT)
        search_entry = ttk.Entry(filters, textvariable=self.search_text, width=18)
        search_entry.pack(side=LEFT, padx=6)
        for variable, values in [
            (self.status_filter, ["All", "Valid", "Corrupted", "Invalid"]),
            (self.type_filter, ["All", "JPEG", "PNG"]),
            (self.confidence_filter, ["All", ">80%", ">50%", "<50%"]),
        ]:
            combo = ttk.Combobox(filters, textvariable=variable, values=values, state="readonly", width=10)
            combo.pack(side=LEFT, padx=(0, 6))
            combo.bind("<<ComboboxSelected>>", lambda _event: self._refresh_filtered_views())
        search_entry.bind("<KeyRelease>", lambda _event: self._refresh_filtered_views())

        columns = ("candidate", "filename", "type", "start", "size", "confidence", "entropy", "sha256", "status")
        self.results_tree = ttk.Treeview(frame, columns=columns, show="headings", height=16)
        for column, heading, width in [
            ("candidate", "Candidate", 80),
            ("filename", "Filename", 170),
            ("type", "Type", 70),
            ("start", "Start Offset", 120),
            ("size", "Size", 100),
            ("confidence", "Confidence", 100),
            ("entropy", "Entropy", 80),
            ("sha256", "Recovered File SHA256", 180),
            ("status", "Status", 100),
        ]:
            self.results_tree.heading(column, text=heading)
            self.results_tree.column(column, width=width, anchor=W)

        scrollbar = ttk.Scrollbar(frame, orient=VERTICAL, command=self._scroll_results_y)
        self.results_tree.configure(yscrollcommand=scrollbar.set)
        self.results_tree.pack(side=LEFT, fill=BOTH, expand=True)
        scrollbar.pack(side=RIGHT, fill="y")
        self.results_tree.bind("<<TreeviewSelect>>", self.on_result_selected)

    def _build_gallery_panel(self, parent: ttk.Frame) -> None:
        frame = ttk.LabelFrame(parent, text="Thumbnail Gallery")
        frame.pack(fill=BOTH, expand=True, pady=(10, 0))
        self.gallery_tree = ttk.Treeview(frame, columns=("type", "status", "confidence"), show="tree headings", height=6)
        self.gallery_tree.heading("#0", text="Filename")
        self.gallery_tree.heading("type", text="Type")
        self.gallery_tree.heading("status", text="Status")
        self.gallery_tree.heading("confidence", text="Confidence")
        self.gallery_tree.column("#0", width=220, anchor=W)
        self.gallery_tree.column("type", width=60, anchor=W)
        self.gallery_tree.column("status", width=90, anchor=W)
        self.gallery_tree.column("confidence", width=90, anchor=W)
        scrollbar = ttk.Scrollbar(frame, orient=VERTICAL, command=self._scroll_gallery_y)
        self.gallery_tree.configure(yscrollcommand=scrollbar.set)
        self.gallery_tree.pack(side=LEFT, fill=BOTH, expand=True)
        scrollbar.pack(side=RIGHT, fill="y")
        self.gallery_tree.bind("<<TreeviewSelect>>", self.on_gallery_selected)

    def _build_preview_panel(self, parent: ttk.Frame) -> None:
        frame = ttk.LabelFrame(parent, text="Image Preview")
        frame.pack(fill=BOTH, expand=True, padx=(10, 0))
        self.preview_label = ttk.Label(frame, text="No image selected", anchor="center")
        self.preview_label.pack(fill=BOTH, expand=True, padx=8, pady=8)

    def _build_metadata_panel(self, parent: ttk.Frame) -> None:
        frame = ttk.LabelFrame(parent, text="Forensic Metadata")
        frame.pack(fill=X, padx=(10, 0), pady=(10, 0))
        fields = [
            ("Filename", "filename"),
            ("Type", "type"),
            ("Offset", "offset"),
            ("Size", "size"),
            ("Confidence", "confidence"),
            ("Entropy", "entropy"),
            ("Status", "status"),
            ("Reason", "reason"),
            ("Recovered File SHA256", "sha256"),
        ]
        for row, (label, key) in enumerate(fields):
            ttk.Label(frame, text=label, foreground="#6b7280").grid(row=row, column=0, sticky=W, padx=8, pady=4)
            ttk.Label(frame, textvariable=self.metadata_values[key], wraplength=360).grid(
                row=row, column=1, sticky=W, padx=8, pady=4
            )
        frame.columnconfigure(1, weight=1)

    def _build_hash_panel(self, parent: ttk.Frame) -> None:
        frame = ttk.LabelFrame(parent, text="Hash Verification")
        frame.pack(fill=X, padx=(10, 0), pady=(10, 0))
        ttk.Label(frame, text="Evidence SHA256", foreground="#6b7280").grid(row=0, column=0, sticky=W, padx=8, pady=4)
        ttk.Label(frame, textvariable=self.evidence_sha256, wraplength=360).grid(row=0, column=1, sticky=W, padx=8, pady=4)
        ttk.Label(frame, text="Selected image SHA256", foreground="#6b7280").grid(row=1, column=0, sticky=W, padx=8, pady=4)
        ttk.Label(frame, textvariable=self.selected_image_sha256, wraplength=360).grid(row=1, column=1, sticky=W, padx=8, pady=4)
        ttk.Button(frame, text="Copy hash", command=self.copy_selected_hash).grid(row=0, column=2, rowspan=2, padx=8)
        frame.columnconfigure(1, weight=1)

    def _build_hex_panel(self, parent: ttk.Frame) -> None:
        frame = ttk.LabelFrame(parent, text="Hex Preview")
        frame.pack(fill=BOTH, expand=True, padx=(10, 0), pady=(10, 0))
        self.hex_text = Text(frame, height=10, wrap="none", font=("Consolas", 9))
        yscroll = ttk.Scrollbar(frame, orient=VERTICAL, command=self._scroll_hex_y)
        self.hex_text.configure(yscrollcommand=yscroll.set)
        self.hex_text.tag_configure("signature", background="#fde68a", foreground="#111827")
        self.hex_text.tag_configure("footer", background="#bfdbfe", foreground="#111827")
        self.hex_text.pack(side=LEFT, fill=BOTH, expand=True)
        yscroll.pack(side=RIGHT, fill="y")
        self._clear_hex()

    def _scroll_results_y(self, *args: str) -> None:
        yview = cast(Callable[..., None], getattr(self.results_tree, "yview"))
        yview(*args)

    def _scroll_hex_y(self, *args: str) -> None:
        yview = cast(Callable[..., None], getattr(self.hex_text, "yview"))
        yview(*args)

    def _scroll_gallery_y(self, *args: str) -> None:
        yview = cast(Callable[..., None], getattr(self.gallery_tree, "yview"))
        yview(*args)

    def _scroll_log_y(self, *args: str) -> None:
        yview = cast(Callable[..., None], getattr(self.log_text, "yview"))
        yview(*args)

    def choose_input(self) -> None:
        patterns = " ".join(f"*{extension}" for extension in sorted(SUPPORTED_EXTENSIONS))
        path = filedialog.askopenfilename(
            title="Select raw forensic image",
            filetypes=[("Raw forensic images", patterns), ("All files", "*.*")],
        )
        if path:
            self.input_path.set(path)

    def choose_output(self) -> None:
        path = filedialog.askdirectory(title="Select output folder")
        if path:
            self.output_dir.set(path)

    def check_device(self) -> None:
        self.check_device_button.configure(state=DISABLED)
        self.device_status_text.set("Checking...")
        self.root_status_text.set("Unknown")
        self.device_message_text.set("Detecting connected Android device using ADB...")
        self._append_log("Detecting Android device with adb devices...")
        threading.Thread(target=self._device_worker, daemon=True).start()
        self.root.after(100, self._poll_device_queue)

    def _device_worker(self) -> None:
        try:
            self.device_queue.put(self.acquisition_manager.detect_device())
        except Exception as exc:
            self.device_queue.put(exc)

    def _poll_device_queue(self) -> None:
        try:
            item = self.device_queue.get_nowait()
        except queue.Empty:
            self.root.after(100, self._poll_device_queue)
            return

        self.check_device_button.configure(state=NORMAL)
        if isinstance(item, Exception):
            self.device_status_text.set("Device check error")
            self.root_status_text.set("Unknown")
            self.device_message_text.set(str(item))
            self._set_forensic_mode_available(False)
            return

        self._apply_device_status(item)

    def _apply_device_status(self, status: AndroidDeviceInfo) -> None:
        self.last_device_info = status
        serial_suffix = f" ({status.serial})" if status.serial else ""
        self.device_status_text.set(f"{status.state.value}{serial_suffix}")
        self.root_status_text.set(status.root.value)
        self.device_message_text.set(status.message)
        self._set_forensic_mode_available(status.forensic_mode_available)
        self._append_log(f"Device status: {status.state.value}{serial_suffix}. Root status: {status.root.value}.")
        if status.serial and status.state.value == "Connected":
            self.device_info = self.acquisition_manager.collect_device_info(status.serial, status.root)
        else:
            self.device_info = DeviceInfo(root_status=status.root.value, connected=False)
        self._update_device_info_panel()

    def _set_forensic_mode_available(self, available: bool) -> None:
        self.forensic_mode_radio.configure(state=NORMAL if available else DISABLED)
        if not available:
            self.operation_mode.set("Logical Mode")

    def acquire_evidence(self) -> None:
        self._start_acquisition(auto_scan=False)

    def acquire_and_scan(self) -> None:
        self._start_acquisition(auto_scan=True)

    def _start_acquisition(self, auto_scan: bool) -> None:
        acquisition_dir = Path.cwd() / "temp_acquisition"
        if auto_scan and not self.output_dir.get():
            self.output_dir.set(str(acquisition_dir / "recovered"))
        mode = AcquisitionMode.FORENSIC if self.operation_mode.get() == AcquisitionMode.FORENSIC.value else AcquisitionMode.LOGICAL
        if mode is AcquisitionMode.FORENSIC and (
            self.last_device_info is None or self.last_device_info.root is not RootStatus.ROOTED
        ):
            messagebox.showerror("Root required", "Forensic Mode is enabled only after root is confirmed.")
            self._set_forensic_mode_available(False)
            return

        self.acquisition_running = True
        self._set_running(True)
        self.stats_values["state"].set("Acquiring Evidence")
        self.status_text.set("Acquisition running...")
        self._append_log(f"{mode.value} acquisition requested.")
        threading.Thread(target=self._acquisition_worker, args=(mode, acquisition_dir, auto_scan), daemon=True).start()
        self.root.after(100, self._poll_acquisition_queue)

    def _acquisition_worker(self, mode: AcquisitionMode, acquisition_dir: Path, auto_scan: bool) -> None:
        try:
            result = self.acquisition_manager.acquire(
                mode,
                acquisition_dir,
                progress=lambda message: self.acquisition_queue.put(message),
            )
            self.acquisition_queue.put(("auto_scan" if auto_scan else "acquired", result))
        except Exception as exc:
            self.acquisition_queue.put(exc)

    def _poll_acquisition_queue(self) -> None:
        keep_polling = self.acquisition_running
        while True:
            try:
                item = self.acquisition_queue.get_nowait()
            except queue.Empty:
                break

            if isinstance(item, str):
                self._append_log(item)
                continue
            if isinstance(item, Exception):
                self.acquisition_running = False
                self._set_running(False)
                self.status_text.set("Acquisition failed.")
                self._append_log(f"Acquisition failed: {item}")
                messagebox.showerror("Acquisition failed", str(item))
                keep_polling = False
                continue

            action, result = item
            evidence_path = Path(result.evidence_path)
            self.acquisition_running = False
            if evidence_path.exists():
                self.input_path.set(str(evidence_path))
            self.status_text.set(result.message)
            self.stats_values["state"].set("Completed")
            self._append_log(f"{result.message} Evidence: {evidence_path}")
            if action == "auto_scan":
                if not evidence_path.exists():
                    self._append_log("No evidence file was created; scan was not started.")
                    self._set_running(False)
                    keep_polling = False
                    continue
                self._append_log("Starting scan automatically...")
                self._append_log("Scanning started from acquired evidence.")
                self._begin_scan(evidence_path, self._scan_output_dir())
            else:
                self._set_running(False)
            keep_polling = False

        if keep_polling:
            self.root.after(100, self._poll_acquisition_queue)

    def _scan_output_dir(self) -> Path:
        if self.output_dir.get():
            return Path(self.output_dir.get())
        output_dir = Path.cwd() / "temp_acquisition" / "recovered"
        self.output_dir.set(str(output_dir))
        return output_dir

    def start_scan(self) -> None:
        input_value = self.input_path.get().strip()
        if not input_value:
            messagebox.showerror("Input required", "Select a raw .img, .dd, or .bin disk image first.")
            return

        input_path = Path(input_value)
        if not input_path.exists():
            messagebox.showerror("Input missing", "The selected forensic image does not exist.")
            return
        if input_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
            messagebox.showerror("Unsupported input", "Only .img, .dd, and .bin forensic images are accepted.")
            return

        output_dir = self._scan_output_dir()
        self._begin_scan(input_path, output_dir)

    def _begin_scan(self, input_path: Path, output_dir: Path) -> None:
        self.results.clear()
        self.timeline_events.clear()
        self.result_by_item.clear()
        self.gallery_by_item.clear()
        self.gallery_images.clear()
        self.results_tree.delete(*self.results_tree.get_children())
        self.gallery_tree.delete(*self.gallery_tree.get_children())
        self._clear_preview()
        self._clear_metadata()
        self._clear_hex()
        self._set_evidence_hash(input_path)
        self.case_values["evidence_filename"].set(input_path.name)
        if self.device_info.model:
            self.case_values["device_model"].set(self.device_info.model)
        if self.device_info.android_version:
            self.case_values["android_version"].set(self.device_info.android_version)
        self.last_stats = None
        self.stop_event.clear()
        self._set_running(True)
        self.stats_values["state"].set("Scanning")
        self.status_text.set("Scanning raw byte stream...")
        self._append_log(f"Scanning started: {input_path}")
        self.progress["value"] = 0
        self.progress_text.set("0%")

        self.worker = threading.Thread(target=self._scan_worker, args=(input_path, output_dir), daemon=True)
        self.worker.start()
        self.root.after(100, self._poll_queue)

    def stop_scan(self) -> None:
        self.stop_event.set()
        self.stats_values["state"].set("Cancelling")
        self.status_text.set("Stopping scan cleanly...")

    def _scan_worker(self, input_path: Path, output_dir: Path) -> None:
        try:
            carver = DeepImageCarver(chunk_size=DEFAULT_CHUNK_SIZE)
            for update in carver.scan(input_path, output_dir, cancel_requested=self.stop_event.is_set):
                self.result_queue.put(update)
        except Exception as exc:
            self.result_queue.put(exc)

    def _poll_queue(self) -> None:
        keep_polling = self.worker is not None and self.worker.is_alive()
        while True:
            try:
                item = self.result_queue.get_nowait()
            except queue.Empty:
                break

            if isinstance(item, Exception):
                self._set_running(False)
                self.status_text.set("Scan failed.")
                messagebox.showerror("Scan failed", str(item))
                keep_polling = False
                continue

            self._apply_update(item)
            if item.done:
                self._set_running(False)
                self.status_text.set("Scan cancelled." if item.stats.stopped else "Scan complete.")
                self.stats_values["state"].set("Cancelled" if item.stats.stopped else "Completed")
                if not item.stats.stopped:
                    self.progress["value"] = 100
                    self.progress_text.set("100%")
                    self._append_log("Recovery completed.")
                keep_polling = False

        if keep_polling:
            self.root.after(100, self._poll_queue)

    def _apply_update(self, update: ScanUpdate) -> None:
        self.last_stats = update.stats
        self._update_stats(update.stats)
        for message in update.log_messages:
            self._append_log(message)
        if update.result:
            self.results.append(update.result)
            self.timeline_events.append(
                RecoveryTimelineEvent(
                    timestamp=datetime.now().isoformat(timespec="seconds"),
                    candidate_id=update.result.candidate_id,
                    filename=update.result.filename,
                    offset=update.result.start_offset,
                    file_type=update.result.file_type,
                    status=update.result.status.value,
                    confidence=update.result.confidence,
                )
            )
            self._refresh_results_view()
            self._refresh_gallery()
            self._update_recovery_statistics()
            if not self.results_tree.selection():
                self._show_metadata(update.result)
                self._show_preview(update.result)
                self._show_hex(update.result)
            self._append_log(
                f"Carved {update.result.file_type} candidate at offset {update.result.start_offset:,}: "
                f"{update.result.status.value}, confidence {update.result.confidence}%."
            )

    def _update_stats(self, stats: ScanStats) -> None:
        total = max(stats.total_size, 1)
        percent = min(100, int((stats.bytes_scanned / total) * 100))
        self.progress["value"] = percent
        self.progress_text.set(f"{percent}%")
        self.stats_values["state"].set(stats.state)
        self.stats_values["bytes"].set(f"{stats.bytes_scanned:,} / {stats.total_size:,}")
        self.stats_values["files"].set(str(stats.files_scanned))
        self.stats_values["signatures"].set(str(stats.signatures_found))
        self.stats_values["valid"].set(str(stats.valid_recoveries))
        self.stats_values["corrupted"].set(str(stats.corrupted_candidates))
        self.stats_values["invalid"].set(str(stats.invalid_candidates))
        self.stats_values["offset"].set(f"0x{stats.current_offset:08X}")
        self.stats_values["file_size"].set(f"{stats.current_file_size:,}")
        self.stats_values["signature"].set(stats.current_signature_type)
        self.stats_values["candidate"].set("-" if stats.current_candidate_id <= 0 else f"#{stats.current_candidate_id}")
        self.stats_values["elapsed"].set(self._format_duration(stats.elapsed_seconds))
        self.stats_values["remaining"].set(
            "-" if stats.estimated_remaining_seconds is None else self._format_duration(stats.estimated_remaining_seconds)
        )

    def _refresh_results_view(self) -> None:
        self.result_by_item.clear()
        self.results_tree.delete(*self.results_tree.get_children())
        for result in self._filtered_results():
            item_id = self.results_tree.insert("", END, values=self._result_values(result))
            self.result_by_item[item_id] = result

    def _refresh_filtered_views(self) -> None:
        self._refresh_results_view()
        self._refresh_gallery()

    def _filtered_results(self) -> list[CarvedResult]:
        query = self.search_text.get().strip().lower()
        status_filter = self.status_filter.get()
        type_filter = self.type_filter.get()
        confidence_filter = self.confidence_filter.get()
        filtered: list[CarvedResult] = []
        for result in self.results:
            if query and query not in result.filename.lower() and query not in str(result.candidate_id):
                continue
            if status_filter != "All" and result.status.value != status_filter:
                continue
            if type_filter == "JPEG" and result.file_type != "JPG":
                continue
            if type_filter == "PNG" and result.file_type != "PNG":
                continue
            if confidence_filter == ">80%" and result.confidence <= 80:
                continue
            if confidence_filter == ">50%" and result.confidence <= 50:
                continue
            if confidence_filter == "<50%" and result.confidence >= 50:
                continue
            filtered.append(result)
        return filtered

    def _result_values(self, result: CarvedResult) -> tuple[object, ...]:
        return (
            f"#{result.candidate_id}",
            result.filename,
            result.file_type,
            result.start_offset,
            result.size,
            f"{result.confidence}%",
            f"{result.entropy_score:.3f}",
            result.sha256,
            result.status.value,
        )

    def _refresh_gallery(self) -> None:
        self.gallery_by_item.clear()
        self.gallery_tree.delete(*self.gallery_tree.get_children())
        for result in self._filtered_results():
            image = self._thumbnail_for(result)
            if image is None:
                item_id = self.gallery_tree.insert(
                    "",
                    END,
                    text=result.filename,
                    values=(result.file_type, result.status.value, f"{result.confidence}%"),
                )
            else:
                item_id = self.gallery_tree.insert(
                    "",
                    END,
                    text=result.filename,
                    image=image,
                    values=(result.file_type, result.status.value, f"{result.confidence}%"),
                )
            self.gallery_by_item[item_id] = result

    def _thumbnail_for(self, result: CarvedResult) -> ImageTk.PhotoImage | None:
        if not result.output_path or not result.output_path.exists():
            return None
        key = str(result.output_path)
        if key in self.gallery_images:
            return self.gallery_images[key]
        try:
            with Image.open(result.output_path) as image:
                image.thumbnail((48, 48))
                thumbnail = ImageTk.PhotoImage(image.copy())
                self.gallery_images[key] = thumbnail
                return thumbnail
        except Exception:
            return None

    def _update_recovery_statistics(self) -> None:
        total = len(self.results)
        jpg = sum(1 for result in self.results if result.file_type == "JPG")
        png = sum(1 for result in self.results if result.file_type == "PNG")
        entropy = sum(result.entropy_score for result in self.results) / total if total else 0
        highest = max((result.confidence for result in self.results), default=0)
        recovered_bytes = sum(result.size for result in self.results if result.output_path is not None)
        self.stats_values["jpg_count"].set(str(jpg))
        self.stats_values["png_count"].set(str(png))
        self.stats_values["average_entropy"].set(f"{entropy:.3f}")
        self.stats_values["highest_confidence"].set(f"{highest}%")
        self.stats_values["recovered_bytes"].set(f"{recovered_bytes:,}")

    def on_result_selected(self, _event: object) -> None:
        selected = self.results_tree.selection()
        if not selected:
            return
        result = self.result_by_item[selected[0]]
        self._show_metadata(result)
        self._show_preview(result)
        self._show_hex(result)

    def on_gallery_selected(self, _event: object) -> None:
        selected = self.gallery_tree.selection()
        if not selected:
            return
        result = self.gallery_by_item[selected[0]]
        self._show_metadata(result)
        self._show_preview(result)
        self._show_hex(result)

    def _show_metadata(self, result: CarvedResult) -> None:
        end = "unknown" if result.end_offset is None else f"{result.end_offset:,}"
        self.metadata_values["filename"].set(result.filename)
        self.metadata_values["type"].set(result.file_type)
        self.metadata_values["offset"].set(f"{result.start_offset:,} -> {end}")
        self.metadata_values["size"].set(f"{result.size:,} bytes")
        self.metadata_values["confidence"].set(f"{result.confidence}%")
        self.metadata_values["entropy"].set(f"{result.entropy_score:.3f}")
        self.metadata_values["status"].set(result.status.value)
        self.metadata_values["reason"].set(result.reason)
        self.metadata_values["sha256"].set(result.sha256 or "-")
        self.selected_image_sha256.set(result.sha256 or "-")

    def _show_preview(self, result: CarvedResult) -> None:
        if not result.output_path or not result.output_path.exists():
            self._clear_preview("No saved preview for invalid candidate")
            return

        try:
            with Image.open(result.output_path) as image:
                image.thumbnail((420, 320))
                self.preview_image = ImageTk.PhotoImage(image.copy())
            self.preview_label.configure(image=self.preview_image, text="")
        except Exception:
            self._clear_preview("Preview unavailable for corrupted image")

    def _clear_preview(self, message: str = "No image selected") -> None:
        self.preview_image = None
        self.preview_label.configure(image="", text=message)

    def _clear_metadata(self) -> None:
        for value in self.metadata_values.values():
            value.set("-")
        self.selected_image_sha256.set("-")

    def _show_hex(self, result: CarvedResult) -> None:
        if not result.output_path or not result.output_path.exists():
            self._clear_hex("No saved bytes for invalid candidate")
            return

        data = result.output_path.read_bytes()[:4096]
        self.hex_text.configure(state=NORMAL)
        self.hex_text.delete("1.0", END)

        for offset in range(0, len(data), 16):
            chunk = data[offset : offset + 16]
            hex_part = " ".join(f"{byte:02X}" for byte in chunk)
            ascii_part = "".join(chr(byte) if 32 <= byte <= 126 else "." for byte in chunk)
            self.hex_text.insert(END, f"{offset:08X}  {hex_part:<47}  |{ascii_part}|\n")

        self._highlight_signature_bytes(data, result.file_type)
        self.hex_text.configure(state=DISABLED)

    def _highlight_signature_bytes(self, data: bytes, file_type: str) -> None:
        if file_type == "JPG":
            header = b"\xff\xd8"
            footer = b"\xff\xd9"
        else:
            header = b"\x89PNG\r\n\x1a\n"
            footer = b"IEND\xaeB`\x82"

        header_index = data.find(header)
        footer_index = data.find(footer)
        if header_index != -1:
            self._tag_byte_range(header_index, len(header), "signature")
        if footer_index != -1:
            self._tag_byte_range(footer_index, len(footer), "footer")

    def _tag_byte_range(self, byte_offset: int, length: int, tag: str) -> None:
        for byte_index in range(byte_offset, min(byte_offset + length, byte_offset + 4096)):
            line = (byte_index // 16) + 1
            column = 10 + (byte_index % 16) * 3
            self.hex_text.tag_add(tag, f"{line}.{column}", f"{line}.{column + 2}")

    def _clear_hex(self, message: str = "No recovered file selected") -> None:
        self.hex_text.configure(state=NORMAL)
        self.hex_text.delete("1.0", END)
        self.hex_text.insert(END, message)
        self.hex_text.configure(state=DISABLED)

    def _append_log(self, message: str) -> None:
        if not hasattr(self, "log_text"):
            return
        self.log_text.configure(state=NORMAL)
        self.log_text.insert(END, f"{message}\n")
        self.log_text.see(END)
        self.log_text.configure(state=DISABLED)

    def _set_evidence_hash(self, input_path: Path) -> None:
        try:
            self.evidence_sha256.set(self._sha256_file(input_path))
        except OSError as exc:
            self.evidence_sha256.set("-")
            self._append_log(f"Evidence SHA256 unavailable: {exc}")

    def _sha256_file(self, path: Path) -> str:
        digest = hashlib.sha256()
        with path.open("rb") as source:
            while chunk := source.read(1024 * 1024):
                digest.update(chunk)
        return digest.hexdigest()

    def _update_device_info_panel(self) -> None:
        self.device_values["manufacturer"].set(self.device_info.manufacturer or "-")
        self.device_values["model"].set(self.device_info.model or "-")
        self.device_values["android_version"].set(self.device_info.android_version or "-")
        self.device_values["serial_number"].set(self.device_info.serial_number or "-")
        self.device_values["sdk_version"].set(self.device_info.sdk_version or "-")
        self.device_values["root_status"].set(self.device_info.root_status or "Unknown")
        self.device_values["brand"].set(self.device_info.brand or "-")
        self.device_values["device_codename"].set(self.device_info.device_codename or "-")
        self.device_values["connected"].set("Device connected" if self.device_info.connected else "Device disconnected")

    def _case_info(self) -> CaseInfo:
        return CaseInfo(
            case_id=self.case_values["case_id"].get(),
            investigator_name=self.case_values["investigator_name"].get(),
            case_description=self.case_values["case_description"].get(),
            acquisition_datetime=self.case_values["acquisition_datetime"].get(),
            evidence_filename=self.case_values["evidence_filename"].get(),
            device_model=self.case_values["device_model"].get(),
            android_version=self.case_values["android_version"].get(),
        )

    def copy_selected_hash(self) -> None:
        value = self.selected_image_sha256.get()
        if not value or value == "-":
            value = self.evidence_sha256.get()
        if value and value != "-":
            self.root.clipboard_clear()
            self.root.clipboard_append(value)
            self._append_log("Hash copied to clipboard.")

    def export_csv_report(self) -> None:
        if not self._ensure_results():
            return
        path = filedialog.asksaveasfilename(
            title="Save CSV forensic report",
            defaultextension=".csv",
            filetypes=[("CSV report", "*.csv")],
        )
        if path:
            self.stats_values["state"].set("Generating Reports")
            self.status_text.set("Generating CSV report...")
            export_csv(
                self.results,
                Path(path),
                case_info=self._case_info(),
                device_info=self.device_info,
                evidence_sha256=self.evidence_sha256.get(),
            )
            self.stats_values["state"].set("Completed")
            messagebox.showinfo("Report exported", f"CSV report saved to:\n{path}")

    def export_html_report(self) -> None:
        if not self._ensure_results():
            return
        path = filedialog.asksaveasfilename(
            title="Save HTML forensic report",
            defaultextension=".html",
            filetypes=[("HTML report", "*.html")],
        )
        if path:
            self.stats_values["state"].set("Generating Reports")
            self.status_text.set("Generating HTML report...")
            export_html(
                self.results,
                Path(path),
                case_info=self._case_info(),
                device_info=self.device_info,
                evidence_sha256=self.evidence_sha256.get(),
            )
            self.stats_values["state"].set("Completed")
            messagebox.showinfo("Report exported", f"HTML report saved to:\n{path}")

    def export_pdf_report(self) -> None:
        if not self._ensure_results():
            return
        path = filedialog.asksaveasfilename(
            title="Save PDF forensic report",
            defaultextension=".pdf",
            filetypes=[("PDF report", "*.pdf")],
        )
        if path:
            self.stats_values["state"].set("Generating Reports")
            self.status_text.set("Generating PDF report...")
            export_pdf(
                self.results,
                self.last_stats,
                Path(path),
                case_info=self._case_info(),
                device_info=self.device_info,
                evidence_sha256=self.evidence_sha256.get(),
                timeline_events=self.timeline_events,
            )
            self.stats_values["state"].set("Completed")
            messagebox.showinfo("Report exported", f"PDF forensic report saved to:\n{path}")

    def export_timeline_reports(self) -> None:
        if not self._ensure_results():
            return
        folder = filedialog.askdirectory(title="Select folder for timeline CSV and JSON")
        if folder:
            self.stats_values["state"].set("Generating Reports")
            self.status_text.set("Generating timeline reports...")
            folder_path = Path(folder)
            export_timeline_csv(self.results, folder_path / "forensic_timeline.csv", events=self.timeline_events)
            export_timeline_json(self.results, folder_path / "forensic_timeline.json", events=self.timeline_events)
            self.stats_values["state"].set("Completed")
            messagebox.showinfo("Timeline exported", f"Timeline reports saved to:\n{folder}")

    def _ensure_results(self) -> bool:
        if not self.results:
            messagebox.showwarning("No results", "Run a scan before exporting a forensic report.")
            return False
        return True

    def _set_running(self, running: bool) -> None:
        self.start_button.configure(state=DISABLED if running else NORMAL)
        self.stop_button.configure(state=NORMAL if running else DISABLED)
        self.check_device_button.configure(state=DISABLED if running else NORMAL)
        self.acquire_button.configure(state=DISABLED if running else NORMAL)
        self.acquire_scan_button.configure(state=DISABLED if running else NORMAL)
        self.pdf_button.configure(state=DISABLED if running else NORMAL)
        self.csv_button.configure(state=DISABLED if running else NORMAL)
        self.html_button.configure(state=DISABLED if running else NORMAL)
        self.timeline_button.configure(state=DISABLED if running else NORMAL)

    def _format_duration(self, seconds: float) -> str:
        total_seconds = max(0, int(seconds))
        hours, remainder = divmod(total_seconds, 3600)
        minutes, secs = divmod(remainder, 60)
        return f"{hours:02d}:{minutes:02d}:{secs:02d}"


def main() -> None:
    root = Tk()
    setattr(root, "_forensic_carver_app", ForensicCarverApp(root))
    root.mainloop()
