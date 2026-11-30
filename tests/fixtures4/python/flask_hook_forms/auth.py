import os
import jwt
from flask import abort, g, request


def require_auth():
    try:
        g.user = jwt.decode(request.headers.get("Authorization", ""), os.environ["JWT_SECRET"], algorithms=["HS256"])
    except Exception:
        abort(401)
