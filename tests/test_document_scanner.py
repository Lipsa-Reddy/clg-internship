import os
import tempfile
import unittest

import pymupdf as fitz

from src.security.document_scanner import DocumentSecurityScanner


class FakeSequenceEngine:

    def __init__(self, results):
        self.results = results

    def analyze(self, text):
        return self.results.pop(0)


class TestDocumentSecurityScanner(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.scanner = DocumentSecurityScanner()

    def test_safe_document(self):
        result = self.scanner.scan_document(
            "data/documents/safe_document.txt"
        )

        self.assertEqual(result["status"], "SAFE")
        self.assertEqual(result["total_threats"], 0)
        self.assertEqual(result["severity"], "NONE")
        self.assertEqual(result["risk_score"], 0)
        self.assertEqual(result["ai_confidence"], 0.0)

    def test_malicious_document(self):
        result = self.scanner.scan_document(
            "data/documents/malicious_document.txt"
        )

        self.assertEqual(result["status"], "BLOCKED")
        self.assertGreater(result["total_threats"], 0)
        self.assertGreater(result["risk_score"], 0)
        self.assertNotEqual(result["severity"], "NONE")
        self.assertGreaterEqual(result["ai_confidence"], 0.0)
        self.assertLessEqual(result["ai_confidence"], 1.0)

    def test_multiple_chunk_risk_aggregation(self):

        scanner = DocumentSecurityScanner.__new__(
            DocumentSecurityScanner
        )

        scanner.chunk_size = 1500

        scanner.security_engine = FakeSequenceEngine([
            {
                "status": "BLOCKED",
                "is_malicious": True,
                "severity": "HIGH",
                "risk_score": 65,
                "ai_confidence": 0.72
            },
            {
                "status": "BLOCKED",
                "is_malicious": True,
                "severity": "CRITICAL",
                "risk_score": 90,
                "ai_confidence": 0.91
            }
        ])

        with tempfile.TemporaryDirectory() as directory:

            file_path = os.path.join(
                directory,
                "multi_chunk.txt"
            )

            with open(file_path, "w", encoding="utf-8") as file:
                file.write("A" * 1500 + "B" * 1500)

            result = scanner.scan_document(file_path)

        self.assertEqual(result["status"], "BLOCKED")
        self.assertEqual(result["total_chunks"], 2)
        self.assertEqual(result["total_threats"], 2)
        self.assertEqual(result["severity"], "CRITICAL")
        self.assertEqual(result["risk_score"], 90)
        self.assertEqual(result["ai_confidence"], 0.91)

    def test_pdf_text_extraction(self):
        with tempfile.TemporaryDirectory() as directory:
            pdf_path = os.path.join(directory, "test.pdf")

            document = fitz.open()
            page = document.new_page()
            page.insert_text((50, 50), "This is a safe test document.")
            document.save(pdf_path)
            document.close()

            text = self.scanner.extract_text(pdf_path)

            self.assertIn("safe test document", text)

    def test_unsupported_file_format(self):
        with self.assertRaises(ValueError):
            self.scanner.extract_text("example.docx")

    def test_missing_document(self):
        with self.assertRaises(FileNotFoundError):
            self.scanner.scan_document("missing_document.txt")

    def test_document_size_limit(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = os.path.join(directory, "large.txt")

            with open(file_path, "wb") as file:
                file.truncate(10 * 1024 * 1024 + 1)

            with self.assertRaises(ValueError):
                self.scanner.scan_document(file_path)

    def test_empty_document(self):
        with tempfile.TemporaryDirectory() as directory:
            file_path = os.path.join(directory, "empty.txt")

            open(file_path, "w").close()

            with self.assertRaises(ValueError):
                self.scanner.scan_document(file_path)


if __name__ == "__main__":
    unittest.main(verbosity=2)
