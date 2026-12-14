import requests
from flask import Blueprint, jsonify, request
from flask_login import login_required

from app import db, User

admin = Blueprint("admin", __name__, url_prefix="/admin")


@admin.route("/users")
@login_required
def list_users():
    return jsonify([u.email for u in User.query.all()])


@admin.route("/users/<int:user_id>")
@login_required
def get_user(user_id):
    return jsonify(email=User.query.get_or_404(user_id).email)


@admin.route("/users/<int:user_id>", methods=["PUT"])
@login_required
def update_user(user_id):
    user = User.query.get_or_404(user_id)
    user.email = request.json["email"]
    db.session.commit()
    return jsonify(email=user.email)


@admin.route("/users/<int:user_id>", methods=["DELETE"])
@login_required
def delete_user(user_id):
    db.session.delete(User.query.get_or_404(user_id))
    db.session.commit()
    return "", 204


@admin.route("/users/<int:user_id>/password", methods=["POST"])
@login_required
def reset_password(user_id):
    user = User.query.get_or_404(user_id)
    user.password_hash = request.json["password"]
    db.session.commit()
    return "", 204


@admin.route("/users/search")
@login_required
def search_users():
    q = request.args.get("q", "")
    return jsonify([u.email for u in User.query.filter(User.email.contains(q)).all()])


@admin.route("/users/export")
@login_required
def export_users():
    rows = User.query.all()
    requests.post("https://reports.internal.example.com/upload", json=[u.email for u in rows], verify=False)
    return "", 202


@admin.route("/audit")
@login_required
def audit_log():
    return jsonify([])


@admin.route("/stats")
@login_required
def stats():
    return jsonify(users=User.query.count())


@admin.route("/health")
def health():
    return "ok"


@admin.route("/version")
def version():
    return jsonify(version="1.4.2")
