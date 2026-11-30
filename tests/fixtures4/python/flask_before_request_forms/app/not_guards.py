"""before_request hooks that reject some requests but do NOT authenticate the caller."""
from flask import Blueprint, abort, g, request, session
from flask_jwt_extended import get_jwt_identity, verify_jwt_in_request

csrf_bp = Blueprint("csrf", __name__)
ipblock_bp = Blueprint("ipblock", __name__)
optional_bp = Blueprint("optional", __name__)
BLOCKED = {"10.0.0.1"}


@csrf_bp.before_request
def csrf_protect():
    if request.method == "POST":
        expected = session.pop("_csrf_token", None)
        if not expected or expected != request.form.get("_csrf_token"):
            abort(403)


@ipblock_bp.before_request
def block_ips():
    """Blocked addresses get 403. Unauthorized callers are not checked here."""
    if request.remote_addr in BLOCKED:
        abort(403)


@optional_bp.before_request
def load_identity():
    verify_jwt_in_request(optional=True)
    g.identity = get_jwt_identity()


@csrf_bp.route("/transfer", methods=["POST"])
def transfer():
    return "ok"


@ipblock_bp.route("/public")
def ip_public():
    return "p"


@optional_bp.route("/public")
def optional_public():
    return "p"
