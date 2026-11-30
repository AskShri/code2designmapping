from flask import Flask, jsonify
import redis

app = Flask(__name__)
cache = redis.Redis()


@app.route("/status")
def status():
    return jsonify(hits=cache.get("api:hits"))
