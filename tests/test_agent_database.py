import os
import tempfile
import unittest

from src.authentication.agent_database import AgentDatabase


class TestAgentDatabase(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        db_path = os.path.join(self.temp_dir.name, "test_agents.db")
        self.db = AgentDatabase(db_path)

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_register_and_retrieve_agent(self):
        self.db.register_agent("test_agent", "TEST_PUBLIC_KEY")
        self.assertEqual(
            self.db.get_agent("test_agent"),
            "TEST_PUBLIC_KEY"
        )

    def test_unknown_agent(self):
        self.assertIsNone(self.db.get_agent("unknown_agent"))

    def test_list_agents(self):
        self.db.register_agent("agent_b", "KEY_B")
        self.db.register_agent("agent_a", "KEY_A")

        agents = self.db.list_agents()

        self.assertEqual(len(agents), 2)
        self.assertEqual(agents[0]["agent_id"], "agent_a")
        self.assertEqual(agents[1]["agent_id"], "agent_b")
        self.assertEqual(agents[0]["status"], "ACTIVE")
        self.assertIn("created_at", agents[0])

    def test_list_agents_empty_database(self):
        agents = self.db.list_agents()
        self.assertEqual(agents, [])


if __name__ == "__main__":
    unittest.main(verbosity=2)
