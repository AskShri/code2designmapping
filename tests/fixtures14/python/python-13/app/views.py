from flask import Blueprint, request, jsonify
from .models import Article, Comment

bp = Blueprint("articles", __name__)


@bp.route("/articles", methods=["POST"])
def make_article():
    article = Article.create(title=request.json["title"])
    return jsonify(id=article.id)


@bp.route("/articles/<int:id>", methods=["PUT"])
def update_article(id):
    article = Article.query.get(id)
    article.update(title=request.json["title"])
    return jsonify(id=article.id)


@bp.route("/articles/<int:id>", methods=["DELETE"])
def delete_article(id):
    article = Article.query.get(id)
    article.delete()
    return "", 204


@bp.route("/articles/<int:id>/hide", methods=["POST"])
def hide_article(id):
    article = Article.query.get(id)
    article.title = ""
    article.save(commit=True)
    return "", 204


@bp.route("/comments", methods=["POST"])
def make_comment():
    comment = Comment(body=request.json["body"])
    comment.save()
    return "", 201
