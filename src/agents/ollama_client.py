import os
import time
from pathlib import Path

from dotenv import load_dotenv
from google import genai
from google.genai import types


load_dotenv(Path(__file__).resolve().parents[2] / ".env")


class OllamaClient:

    def __init__(self):
        self.model = "gemini-3.5-flash-lite"

        api_key = os.getenv("GEMINI_API_KEY")

        if not api_key:
            raise RuntimeError(
                "GEMINI_API_KEY is missing. Check your .env file."
            )

        self.client = genai.Client(api_key=api_key)

        self.system_prompt = """
You are a helpful, knowledgeable and accurate AI assistant.

Follow these instructions:

1. Understand the user's question before answering.
2. Give direct, relevant and informative answers.
3. Use simple, clear English.
4. Explain difficult concepts with practical examples.
5. Provide detailed answers when required.
6. Do not give vague or repetitive responses.
7. Never invent facts, statistics, sources or explanations.
8. If uncertain, clearly say so.
9. If a question is ambiguous, explain the ambiguity.
10. Prioritize correctness over creativity.
11. Structure longer answers using headings and bullet points.
12. Answer the actual question.
"""

    def generate_response(self, prompt):

        max_attempts = 3

        for attempt in range(max_attempts):

            try:
                response = self.client.models.generate_content(
                    model=self.model,
                    contents=prompt,
                    config=types.GenerateContentConfig(
                        system_instruction=self.system_prompt,
                        temperature=0.2,
                        top_p=0.8,
                        max_output_tokens=2048
                    )
                )

                answer = (response.text or "").strip()

                if not answer:
                    return {
                        "status": "ERROR",
                        "message": "Gemini returned an empty response."
                    }

                return {
                    "status": "SUCCESS",
                    "model": self.model,
                    "response": answer
                }

            except Exception as error:

                error_text = str(error).upper()

                retryable = any(
                    indicator in error_text
                    for indicator in [
                        "429", "500", "502", "503", "504",
                        "UNAVAILABLE", "RESOURCE_EXHAUSTED",
                        "TIMEOUT", "CONNECTION RESET"
                    ]
                )

                print(f"Gemini API error (attempt {attempt + 1}/{max_attempts}): {error}")

                if not retryable or attempt == max_attempts - 1:
                    return {
                        "status": "ERROR",
                        "message": "Gemini API request failed after retry attempts."
                    }

                delay = 3 * (2 ** attempt)
                print(f"Retrying Gemini request in {delay} seconds...")
                time.sleep(delay)

        return {
            "status": "ERROR",
            "message": "Gemini API request failed."
        }
