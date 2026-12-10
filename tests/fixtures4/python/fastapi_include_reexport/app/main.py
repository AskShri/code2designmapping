from fastapi import Depends, FastAPI

from app.auth import get_current_user
from app.routers import accounts_router

app = FastAPI()
app.include_router(accounts_router, prefix="/accounts", dependencies=[Depends(get_current_user)])
