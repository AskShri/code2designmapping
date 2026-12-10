"""before_request hooks that DO authenticate every request of their blueprint."""
from flask import Blueprint, abort, redirect, request, session, url_for
from flask_login import current_user, login_required

ok_bp = Blueprint("ok", __name__)
callform_bp = Blueprint("callform", __name__)
wrapped_bp = Blueprint("wrapped", __name__)
redirect_bp = Blueprint("redirect", __name__)
helper_bp = Blueprint("helper", __name__)
exempt_bp = Blueprint("exempt", __name__)


@ok_bp.before_request
def ok_guard():
    if not session.get("user"):
        abort(401)


def check_auth():
    if not session.get("user"):
        abort(401)


callform_bp.before_request(check_auth)                    # call form
wrapped_bp.before_request(login_required(lambda: None))   # call form around an auth decorator


@redirect_bp.before_request
def to_login():
    if not current_user.is_authenticated:
        return redirect(url_for("auth.login"))


def require_api_key():
    if request.headers.get("X-Api-Key") != "k":
        abort(401)


@helper_bp.before_request
def delegate():
    require_api_key()


@exempt_bp.before_request
def guard_with_allow_list():
    if request.endpoint in ("exempt.login",):
        return
    if "user" not in session:
        abort(401)


@ok_bp.route("/users")
def ok_users():
    return "u"


@callform_bp.route("/users")
def callform_users():
    return "u"


@wrapped_bp.route("/users")
def wrapped_users():
    return "u"


@redirect_bp.route("/users")
def redirect_users():
    return "u"


@helper_bp.route("/things")
def helper_things():
    return "t"


@exempt_bp.route("/login", methods=["POST"])
def login():
    return "ok"


@exempt_bp.route("/secret")
def exempt_secret():
    return "s"
