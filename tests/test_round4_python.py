"""Round 4 review findings for the Python detector (fixtures in tests/fixtures4/python)."""
import os
from conftest import ROOT
from helpers import model, by_route
from code2design.pipeline import analyze

FX = os.path.join(ROOT, "tests", "fixtures4", "python")


def fx(name):
    return os.path.join(FX, name)


def controls(ir):
    """'METHOD /path' -> [(kind, name, conditional)]"""
    ctl = {c["id"]: c for c in ir["controls"]}
    return {f"{e['method']} {e['path']}": [(ctl[c]["kind"], ctl[c]["name"], bool(ctl[c].get("conditional"))) for c in e["controls"]] for e in ir["entry_points"]}


def unauth(ir):
    return sorted(w["name"].split(" on ", 1)[1] for w in ir["weaknesses"] if w["kind"] == "unauthenticated_entry_point")


# ---------------------------------------------------------------- consistency#2, python#3: Flask request hooks
def test_flask_hook_forms_call_nested_redirect_delegation():
    ir = model(fx("flask_hook_forms"))
    r = by_route(ir)
    for route in ("GET /called/items", "GET /redirecting/items", "GET /delegating/items", "GET /nested/items"):
        assert r[route][1] == ["authn"], route
    assert r["GET /plain/items"][1] == []
    assert len(ir["controls"]) == 4 and all(c["scope"] == "router" and len(c["applies_to"]) == 1 for c in ir["controls"])
    assert unauth(ir) == ["GET /plain/items"]


def test_flask_hook_call_form_parity_with_express():
    ir = model(fx("flask_hook_call"))
    r = by_route(ir)
    assert r["POST /api/items"][1] == ["authn"] and r["GET /api/items/{item_id}"][1] == ["authn"]
    assert len(ir["controls"]) == 1 and len(ir["controls"][0]["applies_to"]) == 2
    assert unauth(ir) == ["GET /public"]


def test_flask_before_request_forms_and_non_auth_hooks():
    ir = model(fx("flask_before_request_forms"))
    c = controls(ir)
    kinds = {k: [x[0] for x in v] for k, v in c.items()}
    for route in ("GET /ok/users", "GET /factory/secret", "GET /callform/users", "GET /wrapped/users", "GET /redirect/users", "GET /helper/things"):
        assert kinds[route] == ["authn"], route
    assert "authn" not in kinds["POST /csrf/transfer"]        # CSRF token check with abort(403)
    assert kinds["GET /ipblock/public"] == []                 # address block list; "Unauthorized" only in a docstring
    assert kinds["GET /optional/public"] == []                # verify_jwt_in_request(optional=True)
    assert unauth(ir) == ["GET /ipblock/public", "GET /optional/public", "POST /csrf/transfer"]
    for route in ("POST /exempt/login", "GET /exempt/secret"):    # request.endpoint allow-list
        assert [(k, cond) for k, _n, cond in c[route]] == [("authn", True)]


def test_flask_hook_lookup_is_scope_aware(tmp_path):
    (tmp_path / "app.py").write_text(
        "from flask import Flask, Blueprint, jsonify, abort\napp = Flask(__name__)\n"
        "class Validator:\n    def check(self, x):\n        if not x:\n            abort(401)\n"
        "bp = Blueprint('bp', __name__)\n"
        "def make():\n    def check():\n        pass\n    bp.before_request(check)\nmake()\n"
        "@bp.route('/items')\ndef items(): return jsonify([])\n"
        "app.register_blueprint(bp, url_prefix='/api')\n")
    assert by_route(analyze(str(tmp_path))[3])["GET /api/items"][1] == []     # the method named check is not the hook


# ---------------------------------------------------------------- consistency#4: decorator order
def test_control_decorator_above_route_decorator_does_not_protect_it():
    ir = model(fx("flask_deco_order"))
    c = controls(ir)
    assert c["GET /misordered"] == [] and c["GET /ordered"] == [("authn", "login_required", False)]
    assert unauth(ir) == ["GET /misordered"]
    assert len(ir["controls"]) == 1 and len(ir["controls"][0]["applies_to"]) == 1
    assert any(g.get("path") == "app.py" and "@login_required" in g["detail"] and "above the route decorator" in g["detail"] for g in ir["gaps"])
    s = controls(model(fx("flask_deco_sandwich")))
    assert s["GET /outer"] == [("authn", "login_required", False)] and s["GET /inner"] == []


def test_route_decorator_with_trailing_comment(tmp_path):
    (tmp_path / "app.py").write_text("from flask import Flask\nfrom flask_login import login_required\napp = Flask(__name__)\n\n"
                                     "@app.route('/a')  # comment\n@login_required\ndef a():\n    return 'x'\n")
    assert by_route(analyze(str(tmp_path))[3])["GET /a"][1] == ["authn"]
