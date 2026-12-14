import boto3
from flask import Flask, jsonify

app = Flask(__name__, static_folder=None)
dynamodb = boto3.resource('dynamodb')
users = dynamodb.Table('users')


@app.route('/u/<uid>')
def get_user(uid):
    return jsonify(users.get_item(Key={'id': uid}))
