from typing import Annotated

from fastapi import APIRouter, Depends, FastAPI, Security
from fastapi.security import HTTPBasicCredentials

from app.security import (ScopedUser, basic, get_current_active_user, get_current_user, get_optional_user,
                          load_account, pagination, verify_api_key)

app = FastAPI()
admin = APIRouter(prefix="/admin", dependencies=[Security(get_current_user, scopes=["admin"])])
reports = APIRouter(prefix="/reports")


# baseline: recognised today
@app.get("/direct")
async def direct(user: Annotated[dict, Depends(get_current_user)]):
    return user


# 1. name not classified: get_current_active_user
@app.get("/active")
async def active(user: Annotated[dict, Depends(get_current_active_user)]):
    return user


@app.get("/active-decorator", dependencies=[Depends(get_current_active_user)])
async def active_decorator():
    return {}


# 2. Security(...) in an Annotated parameter
@app.get("/scoped")
async def scoped(user: Annotated[dict, Security(get_current_user, scopes=["items"])]):
    return user


# 2. Security(...) as a parameter default
@app.get("/scoped-default")
async def scoped_default(user=Security(get_current_user, scopes=["items"])):
    return user


# 2. Security(...) in the route decorator
@app.delete("/scoped-decorator", dependencies=[Security(get_current_user, scopes=["admin"])])
async def scoped_decorator():
    return {}


# 2. Alias = Annotated[T, Security(...)]
@app.get("/scoped-alias")
async def scoped_alias(user: ScopedUser):
    return user


# 3. API-key dependency: verify_api_key -> Security(APIKeyHeader)
@app.get("/key")
async def key(k: str = Depends(verify_api_key)):
    return {}


# 3. security-scheme object with a neutral name: HTTPBasic()
@app.get("/basic")
async def basic_auth(credentials: Annotated[HTTPBasicCredentials, Depends(basic)]):
    return {}


# 4. auth only through the dependency chain
@app.get("/transitive")
async def transitive(account: Annotated[dict, Depends(load_account)]):
    return account


# 2. APIRouter(dependencies=[Security(...)])
@admin.get("/stats")
async def stats():
    return {}


# 2. include_router(dependencies=[Security(...)])
@reports.get("/daily")
async def daily():
    return {}


# negative: no dependency
@app.get("/public")
async def public():
    return {}


# negative: a dependency with no auth in its chain
@app.get("/paged")
async def paged(page: Annotated[dict, Depends(pagination)]):
    return page


# negative: optional authentication (auto_error=False) lets anonymous callers through
@app.get("/optional")
async def optional(user: Annotated[dict | None, Depends(get_optional_user)]):
    return user


app.include_router(admin)
app.include_router(reports, dependencies=[Security(get_current_user, scopes=["reports"])])
