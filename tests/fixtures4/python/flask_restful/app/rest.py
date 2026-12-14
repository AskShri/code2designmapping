from flask import Blueprint
from flask_restful import Api, Resource
from flask_login import login_required

api_bp = Blueprint("api", __name__)
api = Api(api_bp)


class UserResource(Resource):
    method_decorators = [login_required]

    def get(self, user_id):
        return {"id": user_id}

    def put(self, user_id):
        return {"id": user_id}


class UserListResource(Resource):
    def get(self):
        return []

    def post(self):
        return {}


api.add_resource(UserResource, "/users/<int:user_id>")
api.add_resource(UserListResource, "/users", "/people")
