"""App factory. The endpoints and their documented weaknesses are in bank.py."""
from contextlib import asynccontextmanager

from fastapi import FastAPI
from sqlalchemy import create_engine, text

from demobank.bank import init_state, router
from demobank.blocklist import BlockList
from demobank.config import Settings
from demobank.events import EventSender, install

BANNER = r"""
======================================================================
  DEMO BANK - INTENTIONALLY VULNERABLE - FOR THE ISOLATED LAB VM ONLY
  Fake data. Do not expose to any network. Do not reuse this code.
======================================================================
"""


def create_app(settings=None, engine=None):
    settings = settings or Settings()

    @asynccontextmanager
    async def lifespan(app):
        app.state.sender.start()
        if app.state.blocklist:
            app.state.blocklist.start()
        yield
        if app.state.blocklist:
            app.state.blocklist.stop()
        app.state.sender.stop()

    app = FastAPI(title="Demo Bank (intentionally vulnerable)", description="Lab attack target. Never expose it to a network.",
                  lifespan=lifespan)
    app.state.settings = settings
    init_state(app)
    install(app, EventSender(settings.BANKSHIELD_EVENTS_URL, settings.INGEST_TOKEN))
    app.state.blocklist = BlockList(settings.blocklist_url, settings.INGEST_TOKEN) if settings.BLOCKLIST else None
    app.include_router(router)
    app.state.engine = engine or create_engine(settings.database_url, pool_pre_ping=True)

    @app.get("/health", tags=["Health"])
    def health():
        with app.state.engine.connect() as c:
            c.execute(text("SELECT 1"))
        return {"status": "healthy", "service": "demobank", "database": "connected",
                "hardened": settings.HARDENED, "events": app.state.sender.stats(),
                "blocklist": app.state.blocklist.stats() if app.state.blocklist else {"on": False}, "warning": "intentionally vulnerable"}

    return app
