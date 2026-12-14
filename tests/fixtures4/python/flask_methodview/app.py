from flask import Flask, Blueprint
from flask.views import MethodView
from flask_sqlalchemy import SQLAlchemy
from flask_login import login_required
from flask_restful import Api, Resource

app = Flask(__name__)
app.config["SQLALCHEMY_DATABASE_URI"] = "postgresql://localhost/app"
db = SQLAlchemy(app)
api = Api(app)


class User(db.Model):
    __tablename__ = "users"
    id = db.Column(db.Integer, primary_key=True)


class UserAPI(MethodView):
    decorators = [login_required]

    def get(self, user_id):
        return str(db.session.get(User, user_id).id)

    def delete(self, user_id):
        db.session.delete(db.session.get(User, user_id))
        db.session.commit()
        return ""


class UserRes(Resource):
    method_decorators = [login_required]

    def get(self, user_id):
        return str(db.session.get(User, user_id).id)


bp = Blueprint("v", __name__, url_prefix="/v")
bp.add_url_rule("/users/<int:user_id>", view_func=UserAPI.as_view("user_api"))
api.add_resource(UserRes, "/r/users/<int:user_id>")
app.register_blueprint(bp)
