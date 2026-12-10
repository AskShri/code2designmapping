import os, jwt
from flask import request, abort, g

def require_auth():
    try:
        g.user = jwt.decode(request.headers.get("Authorization", ""), os.environ["JWT_SECRET"], algorithms=["HS256"])
    except Exception:
        abort(401)
