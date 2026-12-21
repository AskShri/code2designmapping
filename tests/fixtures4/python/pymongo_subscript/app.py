from flask import Flask, request
from pymongo import MongoClient

app = Flask(__name__)
client = MongoClient("mongodb://localhost:27017")
db = client["shop"]                      # database by subscript
users = db["users"]                      # collection by subscript
orders = db.get_collection("orders")     # collection by get_collection
admin = client.admin_db                  # database by attribute
audit = admin.audit                      # collection by attribute


@app.route("/a")
def a():
    return str(db["products"].find_one({"x": 1}))


@app.route("/b", methods=["POST"])
def b():
    users.insert_one(request.json)
    return "ok"


@app.route("/c")
def c():
    return str(orders.count_documents({}))


@app.route("/d")
def d():
    return str(db.products.find_one({"x": 1}))


@app.route("/e", methods=["POST"])
def e():
    audit.insert_one(request.json)
    return "ok"
