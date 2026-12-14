from flask import Blueprint, jsonify
from flask_jwt_extended import jwt_required
bp = Blueprint("v", __name__, url_prefix="/v")

@bp.get("/optional")
@jwt_required(optional=True)
def opt():
    return jsonify(ok=1)

@bp.get("/strict")
@jwt_required()
def strict():
    return jsonify(ok=1)
