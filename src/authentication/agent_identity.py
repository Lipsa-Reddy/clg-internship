import jwt
import uuid

from datetime import datetime, timedelta, timezone
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from jwt.exceptions import InvalidTokenError

from src.authentication.agent_database import AgentDatabase


class AgentIdentityManager:

    def __init__(self, db_path="data/database/agents.db"):

        self.database = AgentDatabase(db_path)

        self.issuer = "ai-agent-security-gateway"
        self.audience = "ai-agent-security-gateway"

        print("Agent Identity Manager Initialized!")

    def generate_agent_keys(self):

        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048
        )

        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )

        public_pem = private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )

        return private_pem, public_pem

    def register_agent(self, agent_id, public_key):

        if isinstance(public_key, bytes):
            public_key = public_key.decode("utf-8")

        self.database.register_agent(agent_id, public_key)

        return {
            "status": "REGISTERED",
            "agent_id": agent_id,
            "message": "Agent successfully registered in SQLite."
        }

    def create_token(self, agent_id, private_key, expires_minutes=15):

        if not self.database.get_agent(agent_id):
            raise ValueError("Agent is not registered!")

        now = datetime.now(timezone.utc)

        payload = {
            "agent_id": agent_id,
            "iss": self.issuer,
            "aud": self.audience,
            "iat": now,
            "exp": now + timedelta(minutes=expires_minutes),
            "jti": str(uuid.uuid4())
        }

        token = jwt.encode(
            payload,
            private_key,
            algorithm="RS256"
        )

        return token

    def verify_token(self, token):

        try:

            unverified_payload = jwt.decode(
                token,
                options={
                    "verify_signature": False,
                    "verify_exp": False,
                    "verify_aud": False
                },
                algorithms=["RS256"]
            )

            agent_id = unverified_payload.get("agent_id")

            public_key = self.database.get_agent(agent_id)

            if not public_key:
                return {
                    "status": "BLOCKED",
                    "message": "Unknown or untrusted agent!"
                }

            payload = jwt.decode(
                token,
                public_key,
                algorithms=["RS256"],
                issuer=self.issuer,
                audience=self.audience,
                options={
                    "require": [
                        "agent_id",
                        "iss",
                        "aud",
                        "iat",
                        "exp",
                        "jti"
                    ]
                }
            )

            return {
                "status": "VERIFIED",
                "agent_id": payload["agent_id"],
                "message": "Agent identity successfully verified."
            }

        except (InvalidTokenError, ValueError, TypeError):
            return {
                "status": "BLOCKED",
                "message": "Invalid or forged agent identity token!"
            }
