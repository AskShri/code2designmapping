from flask import Flask, jsonify
import redis
app = Flask(__name__)
r = redis.Redis(host='cache')

@app.route('/users', methods=['GET'])
def list_users():
    return jsonify(r.get('users'))
