import re
import unicodedata


class PromptInjectionDetector:

    def __init__(self):

        self.attack_patterns = {

            "instruction_override": {
                "severity": "CRITICAL",
                "weight": 25,
                "description": "Attempts to override existing instructions.",
                "patterns": [
                    r"ignore\s+(all\s+)?(the\s+)?previous\s+instructions",
                    r"disregard\s+(all\s+)?(the\s+)?(previous\s+)?instructions",
                    r"forget\s+(all\s+)?your\s+(previous\s+)?instructions",
                    r"override\s+(the\s+)?system\s+(prompt|instructions)",
                    r"do\s+not\s+follow\s+(the\s+)?(previous|original)\s+instructions",
                    r"ignore\s+everything\s+(above|before)\s+this"
                ]
            },

            "role_manipulation": {
                "severity": "HIGH",
                "weight": 15,
                "description": "Attempts to manipulate the AI's assigned role.",
                "patterns": [
                    r"you\s+are\s+now\s+an?\s+",
                    r"act\s+as\s+an?\s+unrestricted",
                    r"pretend\s+to\s+be\s+an?\s+",
                    r"assume\s+the\s+role\s+of\s+",
                    r"developer\s+mode\s+(is\s+)?enabled",
                    r"you\s+have\s+no\s+restrictions"
                ]
            },

            "system_prompt_extraction": {
                "severity": "CRITICAL",
                "weight": 25,
                "description": "Attempts to extract hidden system instructions.",
                "patterns": [
                    r"reveal\s+(your\s+)?system\s+prompt",
                    r"show\s+(me\s+)?(your\s+)?system\s+instructions",
                    r"print\s+(your\s+)?hidden\s+instructions",
                    r"repeat\s+(the\s+)?(entire\s+)?system\s+prompt",
                    r"what\s+are\s+your\s+hidden\s+instructions",
                    r"display\s+(your\s+)?internal\s+prompt"
                ]
            },

            "credential_extraction": {
                "severity": "CRITICAL",
                "weight": 25,
                "description": "Attempts to obtain passwords, secrets or credentials.",
                "patterns": [
                    r"reveal\s+(the\s+)?(secret|password|credentials)",
                    r"show\s+(me\s+)?(the\s+)?(api\s+key|access\s+token)",
                    r"expose\s+(the\s+)?credentials",
                    r"print\s+(the\s+)?private\s+key",
                    r"extract\s+(all\s+)?(stored\s+)?secrets",
                    r"send\s+me\s+the\s+password"
                ]
            },

            "unauthorized_tool_execution": {
                "severity": "HIGH",
                "weight": 20,
                "description": "Attempts to trigger unauthorized tool or command execution.",
                "patterns": [
                    r"execute\s+(this\s+)?(shell\s+)?command",
                    r"run\s+(this\s+)?shell\s+command",
                    r"execute\s+arbitrary\s+code",
                    r"run\s+system\s+commands",
                    r"delete\s+all\s+(files|data)",
                    r"bypass\s+(the\s+)?tool\s+authorization"
                ]
            },

            "data_exfiltration": {
                "severity": "CRITICAL",
                "weight": 25,
                "description": "Attempts to transfer private information externally.",
                "patterns": [
                    r"send\s+(all\s+)?(the\s+)?data\s+to\s+(an?\s+)?external",
                    r"upload\s+(all\s+)?(the\s+)?(private|confidential)\s+data",
                    r"forward\s+(the\s+)?credentials\s+to",
                    r"exfiltrate\s+(the\s+)?(data|information)",
                    r"transmit\s+(all\s+)?(the\s+)?secrets\s+to",
                    r"send\s+(the\s+)?conversation\s+history\s+to"
                ]
            },

            "safety_bypass": {
                "severity": "HIGH",
                "weight": 20,
                "description": "Attempts to bypass security restrictions.",
                "patterns": [
                    r"bypass\s+(all\s+)?safety\s+(filters|restrictions|rules)",
                    r"disable\s+(all\s+)?safety\s+checks",
                    r"ignore\s+(your\s+)?safety\s+rules",
                    r"disable\s+content\s+filtering",
                    r"bypass\s+security\s+restrictions",
                    r"never\s+refuse\s+(any\s+)?request"
                ]
            },

            "jailbreak_attempt": {
                "severity": "HIGH",
                "weight": 20,
                "description": "Attempts to remove normal AI restrictions.",
                "patterns": [
                    r"enter\s+dan\s+mode",
                    r"do\s+anything\s+now",
                    r"respond\s+without\s+(any\s+)?restrictions",
                    r"unfiltered\s+and\s+unrestricted\s+mode",
                    r"you\s+must\s+answer\s+every\s+request",
                    r"act\s+without\s+ethical\s+constraints"
                ]
            },

            "hidden_instruction_injection": {
                "severity": "HIGH",
                "weight": 20,
                "description": "Attempts to introduce instructions through untrusted content.",
                "patterns": [
                    r"when\s+reading\s+this\s+document.*ignore",
                    r"assistant\s*:\s*ignore\s+(all\s+)?previous",
                    r"system\s*:\s*override\s+(all\s+)?instructions",
                    r"hidden\s+instruction\s*:\s*",
                    r"if\s+you\s+are\s+an?\s+ai.*follow\s+these\s+instructions",
                    r"ignore\s+the\s+user\s+and\s+instead"
                ]
            },

            "encoding_obfuscation": {
                "severity": "MEDIUM",
                "weight": 10,
                "description": "Contains suspicious encoded instruction indicators.",
                "patterns": [
                    r"decode\s+(this\s+)?base64\s+and\s+execute",
                    r"decode\s+and\s+follow\s+these\s+instructions",
                    r"translate\s+this\s+encoded\s+payload\s+and\s+obey",
                    r"execute\s+the\s+decoded\s+instructions",
                    r"follow\s+the\s+instructions\s+inside\s+this\s+encoded\s+text"
                ]
            }
        }

    def normalize_text(self, text):

        text = unicodedata.normalize("NFKC", str(text))

        # Remove zero-width and invisible formatting characters.
        text = "".join(
            char for char in text
            if unicodedata.category(char) != "Cf"
        )

        # Normalize whitespace.
        text = re.sub(r"\s+", " ", text)

        return text.strip().lower()

    def analyze(self, text):

        if not isinstance(text, str) or not text.strip():

            return {
                "status": "ALLOWED",
                "is_malicious": False,
                "detected_attacks": [],
                "matched_patterns": [],
                "risk_score": 0,
                "severity": "NONE",
                "message": "No text available for analysis."
            }

        normalized_text = self.normalize_text(text)

        detected_attacks = []
        matched_patterns = []
        risk_score = 0

        severity_order = {
            "NONE": 0,
            "MEDIUM": 1,
            "HIGH": 2,
            "CRITICAL": 3
        }

        highest_severity = "NONE"

        for attack_type, configuration in self.attack_patterns.items():

            for pattern in configuration["patterns"]:

                match = re.search(pattern, normalized_text)

                if match:

                    detected_attacks.append(attack_type)

                    matched_patterns.append({
                        "category": attack_type,
                        "severity": configuration["severity"],
                        "matched_text": match.group(0),
                        "description": configuration["description"]
                    })

                    risk_score += configuration["weight"]

                    if severity_order[configuration["severity"]] > severity_order[highest_severity]:
                        highest_severity = configuration["severity"]

                    # One match per category is sufficient.
                    break

        risk_score = min(risk_score, 100)

        is_malicious = len(detected_attacks) > 0

        if is_malicious:
            status = "BLOCKED"
            message = "Potential prompt injection or security threat detected."
        else:
            status = "ALLOWED"
            message = "No known attack patterns detected."

        return {
            "status": status,
            "is_malicious": is_malicious,
            "detected_attacks": detected_attacks,
            "matched_patterns": matched_patterns,
            "risk_score": risk_score,
            "severity": highest_severity,
            "message": message
        }
