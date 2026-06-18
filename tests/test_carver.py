from __future__ import annotations

import tempfile
import unittest
from io import BytesIO
from pathlib import Path

from PIL import Image

from forensic_carver.carver import DeepImageCarver
from forensic_carver.models import ValidationStatus
from forensic_carver.reports import export_csv, export_html, export_pdf, export_timeline_csv, export_timeline_json, timeline_rows


def image_bytes(file_type: str) -> bytes:
    image = Image.new("RGB", (12, 12), color=(30, 90, 160))
    buffer = BytesIO()
    image.save(buffer, format=file_type)
    return buffer.getvalue()


class DeepImageCarverTests(unittest.TestCase):
    def test_recovers_embedded_jpeg_and_png_from_noise(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "sample.bin"
            output_dir = workspace / "out"
            jpeg = image_bytes("JPEG")
            png = image_bytes("PNG")
            raw_path.write_bytes(b"NOISE" * 20 + jpeg + b"\x00\xff" * 40 + png + b"TAIL")

            results = [
                update.result
                for update in DeepImageCarver(chunk_size=4096).scan(raw_path, output_dir)
                if update.result is not None
            ]

            valid = [result for result in results if result.status is ValidationStatus.VALID]
            self.assertEqual(len(valid), 2)
            self.assertEqual({result.file_type for result in valid}, {"JPG", "PNG"})
            self.assertTrue(all(result.output_path and result.output_path.exists() for result in valid))
            self.assertTrue(all(result.confidence == 100 for result in valid))
            self.assertTrue(all(result.entropy_score > 0 for result in valid))

    def test_tracks_multiple_close_candidates_independently(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "close.bin"
            output_dir = workspace / "out"
            jpeg = image_bytes("JPEG")
            png = image_bytes("PNG")
            raw_path.write_bytes(b"A" * 17 + jpeg[:20] + png + jpeg[20:] + b"Z" * 17)

            results = [
                update.result
                for update in DeepImageCarver(chunk_size=4096).scan(raw_path, output_dir)
                if update.result is not None
            ]

            self.assertEqual(len(results), 2)
            self.assertEqual(len({result.candidate_id for result in results}), 2)
            self.assertEqual([result.file_type for result in sorted(results, key=lambda item: item.start_offset)], ["JPG", "PNG"])

    def test_rejects_fake_signatures_as_invalid(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "fake.dd"
            output_dir = workspace / "out"
            raw_path.write_bytes(b"abc\xff\xd8fake image data\xff\xd9xyz")

            results = [
                update.result
                for update in DeepImageCarver(chunk_size=4096).scan(raw_path, output_dir)
                if update.result is not None
            ]

            self.assertEqual(len(results), 1)
            self.assertIs(results[0].status, ValidationStatus.INVALID)
            self.assertIsNone(results[0].output_path)

    def test_marks_missing_footer_as_corrupted_or_invalid_without_reconstruction(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "partial.img"
            output_dir = workspace / "out"
            partial = image_bytes("JPEG")[:-2]
            raw_path.write_bytes(b"\x00" * 32 + partial)

            results = [
                update.result
                for update in DeepImageCarver(chunk_size=4096).scan(raw_path, output_dir)
                if update.result is not None
            ]

            self.assertEqual(len(results), 1)
            self.assertIn(results[0].status, {ValidationStatus.CORRUPTED, ValidationStatus.INVALID})
            self.assertIsNone(results[0].end_offset)
            self.assertLess(results[0].confidence, 100)

    def test_finds_signature_across_chunk_boundary(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "boundary.bin"
            output_dir = workspace / "out"
            jpeg = image_bytes("JPEG")
            raw_path.write_bytes(b"A" * 4095 + jpeg + b"B" * 10)

            results = [
                update.result
                for update in DeepImageCarver(chunk_size=4096).scan(raw_path, output_dir)
                if update.result is not None
            ]

            self.assertEqual(len(results), 1)
            self.assertIs(results[0].status, ValidationStatus.VALID)
            self.assertEqual(results[0].start_offset, 4095)

    def test_exports_reports_and_timeline(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "report.bin"
            output_dir = workspace / "out"
            raw_path.write_bytes(image_bytes("PNG"))

            results = [
                update.result
                for update in DeepImageCarver(chunk_size=4096).scan(raw_path, output_dir)
                if update.result is not None
            ]

            csv_path = workspace / "report.csv"
            html_path = workspace / "report.html"
            timeline_csv_path = workspace / "timeline.csv"
            timeline_json_path = workspace / "timeline.json"
            pdf_path = workspace / "report.pdf"
            export_csv(results, csv_path)
            export_html(results, html_path)
            export_timeline_csv(results, timeline_csv_path)
            export_timeline_json(results, timeline_json_path)
            export_pdf(results, None, pdf_path)

            self.assertIn("filename,type,start_offset", csv_path.read_text(encoding="utf-8"))
            self.assertIn("entropy", csv_path.read_text(encoding="utf-8"))
            self.assertIn("Forensic Carving Report", html_path.read_text(encoding="utf-8"))
            self.assertIn('"order"', timeline_json_path.read_text(encoding="utf-8"))
            self.assertIn("order,filename,type", timeline_csv_path.read_text(encoding="utf-8"))
            self.assertGreater(pdf_path.stat().st_size, 1000)

    def test_timeline_sorts_by_start_offset(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "timeline.bin"
            output_dir = workspace / "out"
            jpeg = image_bytes("JPEG")
            png = image_bytes("PNG")
            raw_path.write_bytes(b"A" * 200 + png + b"B" * 50 + jpeg)

            results = [
                update.result
                for update in DeepImageCarver(chunk_size=4096).scan(raw_path, output_dir)
                if update.result is not None
            ]

            rows = timeline_rows(list(reversed(results)))
            self.assertEqual([row["type"] for row in rows], ["PNG", "JPG"])

    def test_rejects_non_raw_input_extension(self) -> None:
        with tempfile.TemporaryDirectory() as temp:
            workspace = Path(temp)
            raw_path = workspace / "normal.jpg"
            raw_path.write_bytes(image_bytes("JPEG"))

            with self.assertRaises(ValueError):
                list(DeepImageCarver(chunk_size=4096).scan(raw_path, workspace / "out"))


if __name__ == "__main__":
    unittest.main()
