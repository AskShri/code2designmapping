from flask import Flask, Blueprint, abort, session


def create_app():
    app = Flask(__name__)
    factory_bp = Blueprint("factory", __name__)

    @factory_bp.before_request          # registered inside the factory: the decorator is indented
    def require_login():
        if not session.get("user"):
            abort(401)

    @factory_bp.route("/secret")
    def secret():
        return "s"

    from .guards import ok_bp, callform_bp, wrapped_bp, redirect_bp, helper_bp, exempt_bp
    from .not_guards import csrf_bp, ipblock_bp, optional_bp
    app.register_blueprint(factory_bp, url_prefix="/factory")
    app.register_blueprint(ok_bp, url_prefix="/ok")
    app.register_blueprint(callform_bp, url_prefix="/callform")
    app.register_blueprint(wrapped_bp, url_prefix="/wrapped")
    app.register_blueprint(redirect_bp, url_prefix="/redirect")
    app.register_blueprint(helper_bp, url_prefix="/helper")
    app.register_blueprint(exempt_bp, url_prefix="/exempt")
    app.register_blueprint(csrf_bp, url_prefix="/csrf")
    app.register_blueprint(ipblock_bp, url_prefix="/ipblock")
    app.register_blueprint(optional_bp, url_prefix="/optional")
    return app
