from fastapi import Depends, FastAPI

from app import routes
from app.auth import get_current_user

app = FastAPI()
app.include_router(routes.public_router)
app.include_router(routes.private_router, prefix="/private", dependencies=[Depends(get_current_user)])
