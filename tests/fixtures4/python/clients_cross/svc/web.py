from flask import Flask
from svc.clients import r, mdb, sqs, ses

app = Flask(__name__)

@app.get("/cart/<uid>")
def cart(uid):
    return r.get(f"cart:{uid}")

@app.get("/products")
def products():
    return list(mdb.products.find({}))

@app.post("/enqueue")
def enqueue():
    sqs.send_message(QueueUrl="q", MessageBody="x")
    return "ok"

@app.post("/mail")
def mail():
    ses.send_email(Source="a", Destination={}, Message={})
    return "ok"
