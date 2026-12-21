from fastapi import Depends, FastAPI

from app.auth import get_current_user
from app.routers import accounts

app = FastAPI()
app.include_router(accounts.router, prefix="/accounts", dependencies=[Depends(get_current_user)])


@app.get("/health")
def health():
    return {"ok": True}
