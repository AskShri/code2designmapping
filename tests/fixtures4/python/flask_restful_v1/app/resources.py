from flask_restful import Resource
from flask_jwt_extended import jwt_required
from app.auth import admin_required


class Protected(Resource):
    method_decorators = [jwt_required()]

    def options(self):
        return {}


class ItemResource(Protected):
    method_decorators = {"delete": [admin_required]}

    def get(self, item_id):
        def post():          # nested helper, not a verb handler
            return 1
        return {"id": item_id, "n": post()}

    def delete(self, item_id):
        return "", 204


class ItemList(Protected):
    def get(self):
        return []

    @admin_required
    def post(self):
        return {}, 201


class Health(Resource):
    def get(self):
        return {"ok": True}


class Login(Protected):
    method_decorators = []        # replaces the inherited list: this endpoint is public

    def post(self):
        return {"token": "x"}
