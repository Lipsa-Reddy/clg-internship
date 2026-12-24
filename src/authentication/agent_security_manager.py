from src.authentication.agent_identity import AgentIdentityManager
from src.authentication.agent_authorization import AgentAuthorization


class AgentSecurityManager:

    def __init__(self):

        self.identity_manager = AgentIdentityManager()
        self.authorization_manager = AgentAuthorization()

        print("Agent Security Manager Initialized!")

    def validate_agent(self, token, requested_permission):

        # Step 1: Verify agent identity
        identity_result = self.identity_manager.verify_token(token)

        if identity_result["status"] != "VERIFIED":

            return {
                "status": "BLOCKED",
                "message": "Agent identity verification failed."
            }

        agent_id = identity_result["agent_id"]

        # Step 2: Check agent permissions
        authorization_result = (
            self.authorization_manager.check_permission(
                agent_id,
                requested_permission
            )
        )

        if authorization_result["status"] != "ALLOWED":

            return {
                "status": "BLOCKED",
                "agent_id": agent_id,
                "message": "Agent does not have permission."
            }

        return {
            "status": "ALLOWED",
            "agent_id": agent_id,
            "permission": requested_permission,
            "message": "Agent identity verified and permission granted."
        }