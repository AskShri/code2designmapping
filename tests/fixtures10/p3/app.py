import os, hmac, hashlib
from flask import Flask, request, abort, jsonify
def sign(v):
    return hmac.new(b'k', v.encode(), hashlib.sha256).hexdigest()

app = Flask(__name__)

@app.route('/transfer', methods=['POST'])
def transfer():
    if not hmac.compare_digest(request.form['csrf_token'], request.cookies['csrf_token']):
        abort(403)
    return jsonify({})
