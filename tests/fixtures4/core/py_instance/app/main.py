from flask import Flask
from app.svc import ItemService
app = Flask(__name__)
svc = ItemService()
@app.get("/items")
def items():
    return svc.list()
@app.get("/items2")
def items2():
    s = ItemService()
    return s.list()
