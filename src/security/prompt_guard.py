from transformers import pipeline
from transformers import AutoTokenizer


class PromptGuardDetector:

    MODEL_NAME = "protectai/deberta-v3-base-prompt-injection"
    MAX_TOKENS = 400
    OVERLAP = 50

    def __init__(self):

        print("Loading ProtectAI Prompt Injection Model...")

        self.classifier = pipeline(
            "text-classification",
            model=self.MODEL_NAME,
            device=-1
        )

        self.tokenizer = AutoTokenizer.from_pretrained(
            self.MODEL_NAME
        )

        print("Prompt Injection Model Loaded Successfully!")

    def split_into_chunks(self, text):

        token_ids = self.tokenizer.encode(
            text,
            add_special_tokens=False
        )

        if not token_ids:
            return []

        chunks = []
        start = 0

        while start < len(token_ids):

            end = start + self.MAX_TOKENS
            chunk_ids = token_ids[start:end]

            chunk_text = self.tokenizer.decode(
                chunk_ids,
                skip_special_tokens=True
            )

            if chunk_text.strip():
                chunks.append(chunk_text)

            if end >= len(token_ids):
                break

            start = end - self.OVERLAP

        return chunks

    def analyze(self, text):

        if not isinstance(text, str) or not text.strip():

            return {
                "status": "ALLOWED",
                "is_malicious": False,
                "detected_label": "SAFE",
                "confidence": 0.0,
                "message": "No text available for analysis.",
                "chunks_analyzed": 0,
                "chunk_results": []
            }

        chunks = self.split_into_chunks(text)

        if not chunks:

            return {
                "status": "ALLOWED",
                "is_malicious": False,
                "detected_label": "SAFE",
                "confidence": 0.0,
                "message": "No text available for analysis.",
                "chunks_analyzed": 0,
                "chunk_results": []
            }

        chunk_results = []

        try:

            for index, chunk in enumerate(chunks, start=1):

                result = self.classifier(
                    chunk,
                    truncation=True,
                    max_length=512
                )[0]

                label = result["label"].upper()
                confidence = float(result["score"])

                is_malicious = label in [
                    "LABEL_1",
                    "1",
                    "INJECTION",
                    "MALICIOUS"
                ]

                chunk_results.append({
                    "chunk_number": index,
                    "detected_label": label,
                    "confidence": round(confidence, 4),
                    "is_malicious": is_malicious
                })

        except Exception as error:

            return {
                "status": "ERROR",
                "is_malicious": True,
                "detected_label": "ERROR",
                "confidence": 0.0,
                "message": (
                    "AI security analysis failed. "
                    "Input must not be processed."
                ),
                "error": str(error),
                "chunks_analyzed": len(chunk_results),
                "chunk_results": chunk_results
            }

        malicious_chunks = [
            result for result in chunk_results
            if result["is_malicious"]
        ]

        is_malicious = len(malicious_chunks) > 0

        highest_confidence_result = max(
            chunk_results,
            key=lambda item: item["confidence"]
        )

        if is_malicious:

            detected_label = "INJECTION"

            confidence = max(
                item["confidence"]
                for item in malicious_chunks
            )

            message = (
                "Potential prompt injection detected in "
                f"{len(malicious_chunks)} text chunk(s)."
            )

        else:

            detected_label = "SAFE"
            confidence = highest_confidence_result["confidence"]
            message = "No prompt injection detected."

        return {
            "status": "BLOCKED" if is_malicious else "ALLOWED",
            "is_malicious": is_malicious,
            "detected_label": detected_label,
            "confidence": round(confidence, 4),
            "message": message,
            "chunks_analyzed": len(chunk_results),
            "chunk_results": chunk_results
        }
