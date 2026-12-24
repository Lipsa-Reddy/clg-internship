import jwt
import uuid
import time

from cryptography.hazmat.primitives import serialization

# Load agent's private key
with open("data/keys/research_agent_private.pem", "rb") as f:
    private_key = serialization.load_pem_private_key(
        f.read(),
        password=None
    )

# JWT payload
payload = {
    "agent_id": "research_agent",
    "iss": "ai-agent-security-gateway",
    "aud": "ai-agent-security-gateway",
    "iat": int(time.time()),
    "exp": int(time.time()) + 3600,
    "jti": str(uuid.uuid4())
}

# Generate signed JWT
token = jwt.encode(
    payload,
    private_key,
    algorithm="RS256"
)

# Save token
with open("data/keys/research_agent_token.txt", "w") as f:
    f.write(token)

print("JWT TOKEN GENERATED SUCCESSFULLY!")
print("Token saved to data/keys/research_agent_token.txt")
