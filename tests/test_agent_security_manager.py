import os
import tempfile
import unittest

from src.authentication.agent_identity import AgentIdentityManager
from src.authentication.agent_security_manager import AgentSecurityManager


class TestAgentSecurityManager(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.temp_dir.name, "agents.db")

        self.security_manager = AgentSecurityManager()

        # Use an isolated identity database
        self.security_manager.identity_manager = AgentIdentityManager(db_path)

        private_key, public_key = (
            self.security_manager.identity_manager.generate_agent_keys()
        )

        self.security_manager.identity_manager.register_agent(
            "research_agent", public_key
        )

        self.token = self.security_manager.identity_manager.create_token(
            "research_agent", private_key
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_authorized_request(self):
        result = self.security_manager.validate_agent(
            self.token, "scan_prompts"
        )
        self.assertEqual(result["status"], "ALLOWED")

    def test_unauthorized_request(self):
        result = self.security_manager.validate_agent(
            self.token, "manage_agents"
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_invalid_token(self):
        result = self.security_manager.validate_agent(
            "invalid.token.value", "scan_prompts"
        )
        self.assertEqual(result["status"], "BLOCKED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
