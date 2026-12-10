import os, hmac, hashlib
from flask import Flask, request, abort, jsonify
from twilio.request_validator import RequestValidator
app = Flask(__name__)

@app.route('/voice', methods=['POST'])
def voice():
    validator = RequestValidator(os.environ.get('TWILIO_AUTH_TOKEN'))
    request_valid = validator.validate(request.url, request.form, request.headers.get('X-TWILIO-SIGNATURE', ''))
    if request_valid:
        return '<Response/>'
    else:
        return abort(403)
