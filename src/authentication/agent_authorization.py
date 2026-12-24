class AgentAuthorization:

    def __init__(self):

        self.agent_permissions = {

            "research_agent": [
                "scan_prompts",
                "search_information"
            ],

            "analysis_agent": [
                "scan_documents",
                "analyze_data"
            ],

            "admin_agent": [
                "scan_prompts",
                "scan_documents",
                "search_information",
                "analyze_data",
                "manage_agents"
            ]
        }

        print("Agent Authorization Manager Initialized!")

    def check_permission(self, agent_id, requested_permission):

        if agent_id not in self.agent_permissions:

            return {
                "status": "BLOCKED",
                "message": "Agent is not authorized."
            }

        allowed_permissions = self.agent_permissions[agent_id]

        if requested_permission in allowed_permissions:

            return {
                "status": "ALLOWED",
                "agent_id": agent_id,
                "permission": requested_permission,
                "message": "Permission granted."
            }

        return {
            "status": "BLOCKED",
            "agent_id": agent_id,
            "permission": requested_permission,
            "message": "Permission denied!"
        }
