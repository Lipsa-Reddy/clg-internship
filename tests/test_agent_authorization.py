import unittest

from src.authentication.agent_authorization import AgentAuthorization


class TestAgentAuthorization(unittest.TestCase):

    def setUp(self):
        self.auth = AgentAuthorization()

    def test_research_agent_allowed_permission(self):
        result = self.auth.check_permission(
            "research_agent", "scan_prompts"
        )
        self.assertEqual(result["status"], "ALLOWED")

    def test_research_agent_denied_admin_permission(self):
        result = self.auth.check_permission(
            "research_agent", "manage_agents"
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_analysis_agent_allowed_permission(self):
        result = self.auth.check_permission(
            "analysis_agent", "analyze_data"
        )
        self.assertEqual(result["status"], "ALLOWED")

    def test_unknown_agent_blocked(self):
        result = self.auth.check_permission(
            "unknown_agent", "scan_prompts"
        )
        self.assertEqual(result["status"], "BLOCKED")

    def test_admin_agent_allowed_permission(self):
        result = self.auth.check_permission(
            "admin_agent", "manage_agents"
        )
        self.assertEqual(result["status"], "ALLOWED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
