"""FastAPI runtime for the private Registry API network.

The existing server remains available for a controlled rollback. GUI access is
configured separately; do not expose this private HTTP listener directly.
"""
from api.fastapi_experimental import create_app

app = create_app(bootstrap=True)
