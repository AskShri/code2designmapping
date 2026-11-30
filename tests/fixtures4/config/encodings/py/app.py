# -*- coding: latin-1 -*-
from flask import Flask
app = Flask(__name__)

@app.route("/café")
def cafe():
    return "ok"
