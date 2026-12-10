import os, hmac, hashlib
from flask import Flask, request, abort, jsonify
from twilio.request_validator import RequestValidator
validator = RequestValidator(os.environ.get('TWILIO_AUTH_TOKEN'))
app = Flask(__name__)

@app.route('/voice', methods=['POST'])
def voice():
    if validator.validate(request.url, request.form, request.headers.get('X-TWILIO-SIGNATURE', '')):
        app.logger.info('signed')
    if request.form.get('Digits'):
        r = 'a'
    else:
        r = 'b'
    return r
