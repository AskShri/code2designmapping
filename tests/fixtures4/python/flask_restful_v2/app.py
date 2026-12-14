from flask import Flask
from flask_httpauth import HTTPBasicAuth
import flask_restful as restful

app = Flask(__name__)
auth = HTTPBasicAuth()
api = restful.Api(app, prefix="/v1", decorators=[auth.login_required])


class Todo(restful.Resource):
    def get(self, todo_id):
        return {}

    def delete(self, todo_id):
        return "", 204


class Ping(restful.Resource):
    def get(self):
        return "pong"


api.add_resource(Todo, "/todos/<todo_id>")
api.add_resource(Ping, "/ping")
