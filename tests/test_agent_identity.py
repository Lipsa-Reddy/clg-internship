import os
import tempfile
import unittest

from src.authentication.agent_identity import AgentIdentityManager


class TestAgentIdentity(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.temp_dir.name, "trusted.db")

        self.manager = AgentIdentityManager(db_path)

        self.private_key, public_key = self.manager.generate_agent_keys()
        self.manager.register_agent("test_agent", public_key)

        self.token = self.manager.create_token(
            "test_agent", self.private_key
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_legitimate_agent(self):
        result = self.manager.verify_token(self.token)
        self.assertEqual(result["status"], "VERIFIED")

    def test_unknown_agent(self):
        unknown_private, unknown_public = (
            self.manager.generate_agent_keys()
        )

        unknown_db = os.path.join(
            self.temp_dir.name, "unknown.db"
        )
        unknown_manager = AgentIdentityManager(unknown_db)
        unknown_manager.register_agent("unknown_agent", unknown_public)

        unknown_token = unknown_manager.create_token(
            "unknown_agent", unknown_private
        )

        result = self.manager.verify_token(unknown_token)
        self.assertEqual(result["status"], "BLOCKED")

    def test_tampered_token(self):
        tampered_token = self.token[:-5] + "abcde"
        result = self.manager.verify_token(tampered_token)
        self.assertEqual(result["status"], "BLOCKED")



    def test_unregistered_agent_cannot_create_token(self):
        with self.assertRaisesRegex(
            ValueError, "Agent is not registered!"
        ):
            self.manager.create_token(
                "unregistered_agent", self.private_key
            )


if __name__ == "__main__":
    unittest.main(verbosity=2)
