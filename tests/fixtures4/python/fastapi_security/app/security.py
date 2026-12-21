from typing import Annotated

from fastapi import Depends, HTTPException, Security
from fastapi.security import APIKeyHeader, HTTPBasic, OAuth2PasswordBearer, SecurityScopes

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="token", scopes={"items": "read items", "admin": "admin"})
api_key_header = APIKeyHeader(name="X-API-Key")
basic = HTTPBasic()
optional_oauth2 = OAuth2PasswordBearer(tokenUrl="token", auto_error=False)


async def get_current_user(security_scopes: SecurityScopes, token: Annotated[str, Depends(oauth2_scheme)]):
    if not token:
        raise HTTPException(status_code=401)
    return {"sub": token}


async def get_current_active_user(current_user: Annotated[dict, Depends(get_current_user)]):
    if current_user.get("disabled"):
        raise HTTPException(status_code=400)
    return current_user


async def verify_api_key(key: str = Security(api_key_header)):
    if key != "expected":
        raise HTTPException(status_code=401)
    return key


# nothing in this name says "auth": the route is authenticated only through the dependency chain
async def load_account(current_user: Annotated[dict, Depends(get_current_active_user)]):
    return {"owner": current_user["sub"]}


# anonymous callers pass: the scheme does not raise, so this must not count as authentication
async def get_optional_user(token: Annotated[str | None, Depends(optional_oauth2)] = None):
    return {"sub": token} if token else None


# a dependency with no authentication anywhere in its chain (must stay uncontrolled)
def pagination(skip: int = 0, limit: int = 50):
    return {"skip": skip, "limit": limit}


ScopedUser = Annotated[dict, Security(get_current_user, scopes=["items"])]
