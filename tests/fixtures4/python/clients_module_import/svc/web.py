from flask import Flask
import svc.clients as c
from svc import clients

app = Flask(__name__)

@app.get("/cart/<uid>")
def cart(uid):
    return c.r.get(f"cart:{uid}")

@app.post("/mail")
def mail():
    clients.ses.send_email(Source="a", Destination={}, Message={})
    return "ok"
