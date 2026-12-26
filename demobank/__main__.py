"""python -m demobank   (from the repo root)"""
import uvicorn

from demobank.config import Settings
from demobank.main import BANNER, create_app
from demobank.seed import write_files

if __name__ == "__main__":
    settings = Settings()
    print(BANNER, flush=True)
    print(f"  Mode: {'HARDENED' if settings.HARDENED else 'VULNERABLE'}", flush=True)
    print(f"  BankShield's block list: {'ON' if settings.BLOCKLIST else 'OFF'}", flush=True)
    app = create_app(settings)
    write_files(app.state.engine, settings.FILES_DIR)
    # Events carry the address that really connected. By default uvicorn believes X-Forwarded-For from this computer.
    uvicorn.run(app, host=settings.LISTEN_HOST, port=settings.LISTEN_PORT, proxy_headers=False)
