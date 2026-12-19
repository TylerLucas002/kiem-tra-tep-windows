from io import BytesIO
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from pypdf import PdfWriter
from pypdf.generic import ArrayObject, DictionaryObject, NameObject, TextStringObject

from scanners.documents.pdf_scan import MAX_PDF_BYTES, inspect_pdf, read_pdf


def pdf_with_link(*, automatic):
    writer = PdfWriter()
    page = writer.add_blank_page(width=200, height=200)
    url = "https://example.invalid/"
    writer.add_uri(0, url, (10, 10, 100, 25))
    if automatic:
        writer.root_object[NameObject("/OpenAction")] = DictionaryObject({
            NameObject("/S"): NameObject("/GoTo"),
            NameObject("/D"): ArrayObject([page.indirect_reference, NameObject("/Fit")]),
            NameObject("/Next"): DictionaryObject({
                NameObject("/S"): NameObject("/URI"), NameObject("/URI"): TextStringObject(url),
            }),
        })
    stream = BytesIO()
    writer.write(stream)
    stream.seek(0)
    return stream


class PdfScanTests(unittest.TestCase):
    def test_click_only_link_has_no_warning(self):
        result = inspect_pdf(pdf_with_link(automatic=False))
        self.assertEqual(result["status"], "completed")
        self.assertFalse(result.get("warnings"))

    def test_automatic_link_in_action_chain_is_reported_by_worker(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "uploaded.bin"
            path.write_bytes(pdf_with_link(automatic=True).getvalue())
            result = read_pdf(path, path.stat().st_size, progress=None)
        self.assertEqual(result["status"], "suspicious")
        self.assertIn("trước khi người dùng bấm", result["warnings"][0])
        self.assertNotIn("example.invalid", result["detail"])

    def test_unreadable_and_oversized_pdfs_are_incomplete(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "uploaded.bin"
            path.write_bytes(b"%PDF-1.7\nInvalid sample\n")
            self.assertEqual(read_pdf(path, MAX_PDF_BYTES + 1, progress=None)["status"], "limited")
            self.assertEqual(read_pdf(path, path.stat().st_size, progress=None)["status"], "failure")
