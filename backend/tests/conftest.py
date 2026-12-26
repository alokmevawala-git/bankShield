import os

# Set before the app is imported. Environment variables win over backend/.env, so tests never use the real token.
os.environ["INGEST_TOKEN"] = "test-only-ingest-token-0123456789abcdef"

INGEST_HEADERS = {"Authorization": f"Bearer {os.environ['INGEST_TOKEN']}"}
