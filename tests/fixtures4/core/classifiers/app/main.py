import os

from fastapi import FastAPI

from app.config import settings

app = FastAPI()

ALLOYDB_SECRET_NAME = os.getenv("ALLOYDB_SECRET_NAME")


@app.get("/health")
def health():
    return {"ok": True, "secret_ref": ALLOYDB_SECRET_NAME, "app": settings.APP_NAME if hasattr(settings, "APP_NAME") else None}
