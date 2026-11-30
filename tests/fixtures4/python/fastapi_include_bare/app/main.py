from fastapi import Depends, FastAPI

from app.auth import get_current_user
from app.users import users_router

app = FastAPI()
app.include_router(users_router, prefix="/users", dependencies=[Depends(get_current_user)])


@app.get("/health")
def health():
    return {"ok": True}
