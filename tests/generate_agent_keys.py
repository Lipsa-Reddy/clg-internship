from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
import os

os.makedirs("data/keys", exist_ok=True)

# Generate RSA private key
private_key = rsa.generate_private_key(
    public_exponent=65537,
    key_size=2048
)

# Export private key
private_pem = private_key.private_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PrivateFormat.PKCS8,
    encryption_algorithm=serialization.NoEncryption()
)

# Export public key
public_pem = private_key.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo
)

# Save keys
with open("data/keys/research_agent_private.pem", "wb") as file:
    file.write(private_pem)

with open("data/keys/research_agent_public.pem", "wb") as file:
    file.write(public_pem)

print("RSA KEYS GENERATED SUCCESSFULLY!")
print("Private key: data/keys/research_agent_private.pem")
print("Public key: data/keys/research_agent_public.pem")