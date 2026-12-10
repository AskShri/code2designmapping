import pugsql
from flask import Flask, jsonify

app = Flask(__name__)
queries = pugsql.module("queries/")
queries.connect("postgresql://app@db/app")


@app.route("/users/<int:user_id>")
def show_user(user_id):
    return jsonify(queries.find_user(user_id=user_id))


@app.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    queries.delete_user(user_id=user_id)
    return "", 204
