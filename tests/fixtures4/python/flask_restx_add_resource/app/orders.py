import psycopg2
from flask import Blueprint
from flask_restx import Api, Resource
from flask_jwt_extended import jwt_required

blueprint = Blueprint("restx", __name__, url_prefix="/x")
api = Api(blueprint)
conn = psycopg2.connect("postgresql://db/shop")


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


class OrderItem(Resource):
    method_decorators = [jwt_required()]

    def get(self, oid):
        cur = conn.cursor()
        cur.execute("SELECT * FROM orders WHERE id=%s", (oid,))
        return cur.fetchone()


api.add_resource(OrderCollection, "/orders")
api.add_resource(OrderItem, "/orders/<int:oid>")
