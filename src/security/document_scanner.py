import os
import pymupdf as fitz

from src.security.security_engine import SecurityEngine


class DocumentSecurityScanner:

    def __init__(self, security_engine=None):
        print("Initializing Document Security Scanner...")
        self.security_engine = (
            security_engine if security_engine is not None
            else SecurityEngine()
        )
        self.chunk_size = 1500
        print("Document Scanner Ready!")

    def extract_text(self, file_path):
        extension = os.path.splitext(file_path)[1].lower()

        if extension == ".pdf":
            document = fitz.open(file_path)
            text = ""

            for page in document:
                text += page.get_text() + "\n"

            document.close()
            return text

        elif extension == ".txt":
            with open(file_path, "r", encoding="utf-8") as file:
                return file.read()

        else:
            raise ValueError("Unsupported file format!")

    def split_text(self, text):
        chunks = []

        for i in range(0, len(text), self.chunk_size):
            chunk = text[i:i + self.chunk_size]

            if chunk.strip():
                chunks.append(chunk)

        return chunks

    def scan_document(self, file_path):

        if not os.path.isfile(file_path):
            raise FileNotFoundError("Document not found!")

        if os.path.getsize(file_path) > 10 * 1024 * 1024:
            raise ValueError("Document exceeds 10 MB limit!")

        print("\nScanning Document:", file_path)

        text = self.extract_text(file_path)

        if not text.strip():
            raise ValueError("Document contains no extractable text!")

        chunks = self.split_text(text)
        suspicious_chunks = []

        severity_order = {
            "NONE": 0,
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4
        }

        overall_severity = "NONE"
        overall_risk_score = 0
        highest_ai_confidence = 0.0

        for index, chunk in enumerate(chunks, 1):

            print(f"Scanning chunk {index}/{len(chunks)}")

            result = self.security_engine.analyze(chunk)

            if result["is_malicious"]:

                chunk_severity = result.get("severity", "NONE")
                chunk_risk_score = int(result.get("risk_score", 0))
                chunk_ai_confidence = float(
                    result.get("ai_confidence", 0.0)
                )

                if severity_order.get(chunk_severity, 0) > severity_order.get(
                    overall_severity, 0
                ):
                    overall_severity = chunk_severity

                overall_risk_score = max(
                    overall_risk_score,
                    chunk_risk_score
                )

                highest_ai_confidence = max(
                    highest_ai_confidence,
                    chunk_ai_confidence
                )

                suspicious_chunks.append({
                    "chunk_number": index,
                    "status": result["status"],
                    "severity": chunk_severity,
                    "risk_score": chunk_risk_score,
                    "detection": result
                })

        is_malicious = len(suspicious_chunks) > 0

        return {
            "file_name": os.path.basename(file_path),
            "total_chunks": len(chunks),
            "suspicious_chunks": suspicious_chunks,
            "total_threats": len(suspicious_chunks),
            "severity": overall_severity,
            "risk_score": overall_risk_score,
            "ai_confidence": round(highest_ai_confidence, 4),
            "status": "BLOCKED" if is_malicious else "SAFE",
            "message": (
                "Malicious content detected in document!"
                if is_malicious
                else "Document passed security scanning."
            ),
            "document_text": text if not is_malicious else ""
        }
