import psycopg2
from flask import Flask
from flask.views import MethodView
from flask_smorest import Api, Blueprint

app = Flask(__name__)
api = Api(app)
blp = Blueprint("pets", __name__, url_prefix="/pets")
conn = psycopg2.connect("postgresql://db/shop")


@blp.route("/")
class Pets(MethodView):
    def get(self):
        cur = conn.cursor()
        cur.execute("SELECT * FROM pets")
        return cur.fetchall()


api.register_blueprint(blp)
