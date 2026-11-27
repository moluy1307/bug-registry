"""Explicit opt-in bootstrap; never a replacement for the legacy server yet."""
from api.fastapi_experimental import create_app

app = create_app(bootstrap=True)
