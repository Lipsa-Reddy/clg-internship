import json
import os
import tempfile
import unittest

from src.security.audit_logger import SecurityAuditLogger


class TestSecurityAuditLogger(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        db_path = os.path.join(
            self.temp_dir.name, "test_audit.db"
        )
        self.logger = SecurityAuditLogger(db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_log_allowed_prompt(self):
        result = self.logger.log_event(
            agent_id="research_agent",
            event_type="PROMPT_SCAN",
            status="ALLOWED",
            details={"is_malicious": False}
        )
        self.assertTrue(result)

    def test_log_blocked_prompt(self):
        result = self.logger.log_event(
            agent_id="research_agent",
            event_type="PROMPT_SCAN",
            status="BLOCKED",
            details={"is_malicious": True}
        )
        self.assertTrue(result)

    def test_retrieve_recent_logs(self):
        self.logger.log_event(
            agent_id="research_agent",
            event_type="PROMPT_SCAN",
            status="ALLOWED",
            details={"is_malicious": False}
        )

        logs = self.logger.get_recent_logs()

        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0][1], "research_agent")
        self.assertEqual(logs[0][3], "ALLOWED")

        details = json.loads(logs[0][4])
        self.assertFalse(details["is_malicious"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
