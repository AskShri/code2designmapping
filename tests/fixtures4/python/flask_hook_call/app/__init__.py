from flask import Flask, jsonify
from .items import bp

app = Flask(__name__)
app.register_blueprint(bp, url_prefix="/api/items")

@app.route("/public")
def public():
    return jsonify(ok=True)

if __name__ == "__main__":
    app.run(port=8080)
