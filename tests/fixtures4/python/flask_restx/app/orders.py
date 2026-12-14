import psycopg2
from flask import Blueprint
from flask_restx import Api, Namespace, Resource
from flask_jwt_extended import jwt_required

blueprint = Blueprint("restx", __name__, url_prefix="/x")
api = Api(blueprint)
ns = Namespace("orders", path="/orders")
api.add_namespace(ns)
conn = psycopg2.connect("postgresql://db/shop")


@ns.route("/")
class OrderCollection(Resource):
    @jwt_required()
    def get(self):
        cur = conn.cursor()
        cur.execute("SELECT * FROM orders")
        return cur.fetchall()

    def post(self):
        cur = conn.cursor()
        cur.execute("INSERT INTO orders (x) VALUES (1)")
        return {}


@ns.route("/<int:oid>")
class OrderItem(Resource):
    method_decorators = [jwt_required()]

    def get(self, oid):
        cur = conn.cursor()
        cur.execute("SELECT * FROM orders WHERE id=%s", (oid,))
        return cur.fetchone()
