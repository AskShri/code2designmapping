from flask import Flask
from .models import db
from .views import bp

app = Flask(__name__)
db.init_app(app)
app.register_blueprint(bp)
