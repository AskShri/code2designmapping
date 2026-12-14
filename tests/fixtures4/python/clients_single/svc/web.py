import boto3
from flask import Flask
from pymongo import MongoClient

mongo = MongoClient("mongodb://mongo")
mdb = mongo["shop"]
ses = boto3.client("ses")
app = Flask(__name__)

@app.get("/products")
def products():
    return list(mdb.products.find({}))

@app.post("/mail")
def mail():
    ses.send_email(Source="a", Destination={}, Message={})
    return "ok"
