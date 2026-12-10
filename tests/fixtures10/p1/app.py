import os, hmac, hashlib
from flask import Flask, request, abort, jsonify
from slack_sdk import WebClient
slack = WebClient(token=os.environ['SLACK_TOKEN'])
app = Flask(__name__)

@app.route('/feedback', methods=['POST'])
def feedback():
    form = FeedbackForm(request.form)
    if not form.is_valid():
        return jsonify(form.errors), 400
    slack.chat_postMessage(channel='#fb', text=form.text)
    return jsonify({})
