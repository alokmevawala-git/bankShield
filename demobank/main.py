"""App factory. The endpoints and their documented weaknesses are in bank.py."""
from fastapi import FastAPI
from sqlalchemy import create_engine, text

from demobank.bank import init_state, router
from demobank.config import Settings

BANNER = r"""
======================================================================
  DEMO BANK - INTENTIONALLY VULNERABLE - FOR THE ISOLATED LAB VM ONLY
  Fake data. Do not expose to any network. Do not reuse this code.
======================================================================
"""


def create_app(settings=None, engine=None):
    settings = settings or Settings()
    app = FastAPI(title="Demo Bank (intentionally vulnerable)", description="Lab attack target. Never expose it to a network.")
    app.state.settings = settings
    init_state(app)
    app.include_router(router)
    app.state.engine = engine or create_engine(settings.database_url, pool_pre_ping=True)

    @app.get("/health", tags=["Health"])
    def health():
        with app.state.engine.connect() as c:
            c.execute(text("SELECT 1"))
        return {"status": "healthy", "service": "demobank", "database": "connected",
                "hardened": settings.HARDENED, "warning": "intentionally vulnerable"}

    return app
