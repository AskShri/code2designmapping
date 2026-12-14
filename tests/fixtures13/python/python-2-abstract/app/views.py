from flask import Blueprint, request

from .models import Comment

bp = Blueprint("comments", __name__)


@bp.route("/comments", methods=["POST"])
def add_comment():
    comment = Comment(body=request.json["body"])
    comment.save()
    return "", 201
