from flask import Flask
from app.extensions import api
from app.resources import ItemResource, ItemList, Health, Login


def create_app():
    app = Flask(__name__)
    api.add_resource(ItemResource, "/items/<int:item_id>")
    api.add_resource(ItemList, "/items", "/things", endpoint="items")
    api.add_resource(Health, "/health")
    api.add_resource(Login, "/login")
    api.init_app(app)
    return app
