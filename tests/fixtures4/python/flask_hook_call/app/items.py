from flask import Blueprint, jsonify, request
from .auth import require_auth

bp = Blueprint("items", __name__)
bp.before_request(require_auth)

@bp.route("/<int:item_id>", methods=["GET"])
def get_item(item_id):
    return jsonify(id=item_id)

@bp.route("/", methods=["POST"])
def create_item():
    return jsonify(request.get_json()), 201
