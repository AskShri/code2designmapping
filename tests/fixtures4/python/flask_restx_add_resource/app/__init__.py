from flask import Flask
from app.orders import blueprint

app = Flask(__name__)
app.register_blueprint(blueprint)
