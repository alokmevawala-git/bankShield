"""python -m demobank   (from the repo root)"""
import uvicorn

from demobank.config import Settings
from demobank.main import BANNER, create_app

if __name__ == "__main__":
    settings = Settings()
    print(BANNER, flush=True)
    uvicorn.run(create_app(settings), host=settings.LISTEN_HOST, port=settings.LISTEN_PORT)
