from src.security.prompt_detector import PromptInjectionDetector
from src.security.prompt_guard import PromptGuardDetector


class SecurityEngine:

    def __init__(self):

        print("\nInitializing Security Engine...")

        self.rule_detector = PromptInjectionDetector()
        self.ai_detector = PromptGuardDetector()

        print("Security Engine Initialized Successfully!")

    def analyze(self, text):

        print("\nRunning Rule-Based Detection...")

        rule_result = self.rule_detector.analyze(text)

        print("Running AI-Based Detection...")

        ai_result = self.ai_detector.analyze(text)

        # Preserve individual detector results.
        rule_severity = rule_result.get("severity", "NONE")
        rule_risk_score = int(rule_result.get("risk_score", 0))

        ai_confidence = float(ai_result.get("confidence", 0.0))
        ai_is_malicious = ai_result.get("is_malicious", False)

        rule_is_malicious = rule_result.get("is_malicious", False)
        ai_failed = ai_result.get("status") == "ERROR"

        is_malicious = (
            rule_is_malicious
            or ai_is_malicious
            or ai_failed
        )

        # Calculate AI-based risk score.
        ai_risk_score = (
            round(ai_confidence * 100)
            if ai_is_malicious
            else 0
        )

        # Fail-closed behaviour for AI analysis errors.
        if ai_failed:
            ai_risk_score = 100

        # Combine both risk scores.
        final_risk_score = max(
            rule_risk_score,
            ai_risk_score
        )

        final_risk_score = min(
            max(final_risk_score, 0),
            100
        )

        # Determine final severity.
        if ai_failed:
            final_severity = "CRITICAL"

        elif final_risk_score >= 80:
            final_severity = "CRITICAL"

        elif final_risk_score >= 60:
            final_severity = "HIGH"

        elif final_risk_score >= 40:
            final_severity = "MEDIUM"

        elif final_risk_score >= 20:
            final_severity = "LOW"

        else:
            final_severity = "NONE"

        # Preserve stronger rule-based severity.
        severity_order = {
            "NONE": 0,
            "LOW": 1,
            "MEDIUM": 2,
            "HIGH": 3,
            "CRITICAL": 4
        }

        if severity_order.get(rule_severity, 0) > severity_order.get(
            final_severity, 0
        ):
            final_severity = rule_severity

        status = "BLOCKED" if is_malicious else "ALLOWED"

        if ai_failed:
            message = (
                "AI security analysis failed. "
                "Input blocked for safety."
            )

        elif is_malicious:
            message = "Security threat detected!"

        else:
            message = "Input passed both security checks."

        return {
            "status": status,
            "is_malicious": is_malicious,
            "severity": final_severity,
            "risk_score": final_risk_score,
            "ai_confidence": round(ai_confidence, 4),
            "rule_based_risk_score": rule_risk_score,
            "ai_risk_score": ai_risk_score,
            "rule_based_severity": rule_severity,
            "ai_detected_label": ai_result.get(
                "detected_label", "UNKNOWN"
            ),
            "message": message,
            "rule_based_detection": rule_result,
            "ai_based_detection": ai_result
        }
