from flask import Flask, Blueprint, abort, g, jsonify, redirect, session, url_for
from auth import require_auth

app = Flask(__name__)

# 1. call form, hook defined in another file (the original finding's fixture)
called = Blueprint("called", __name__)
called.before_request(require_auth)


@called.route("/items")
def called_items():
    return jsonify([])


# 2. decorator form whose body redirects anonymous users to the login view
redirecting = Blueprint("redirecting", __name__)


@redirecting.before_request
def need_login():
    if "user_id" not in session:
        return redirect(url_for("auth.login"))


@redirecting.route("/items")
def redirecting_items():
    return jsonify([])


# 3. decorator form that delegates to a helper which aborts with 401
delegating = Blueprint("delegating", __name__)


@delegating.before_request
def check():
    require_auth()


@delegating.route("/items")
def delegating_items():
    return jsonify([])


# 4. decorator form nested in a function (app-factory style)
def init_nested(flask_app):
    nested = Blueprint("nested", __name__)

    @nested.before_request
    def nested_guard():
        if "user_id" not in session:
            abort(401)

    @nested.route("/items")
    def nested_items():
        return jsonify([])

    flask_app.register_blueprint(nested, url_prefix="/nested")


# negative: hooks that enforce nothing must not become controls
plain = Blueprint("plain", __name__)


def set_locale():
    g.locale = "en"


plain.before_request(set_locale)


@plain.before_request
def before_request():
    g.seen = True


@plain.route("/items")
def plain_items():
    return jsonify([])


app.register_blueprint(called, url_prefix="/called")
app.register_blueprint(redirecting, url_prefix="/redirecting")
app.register_blueprint(delegating, url_prefix="/delegating")
app.register_blueprint(plain, url_prefix="/plain")
init_nested(app)
