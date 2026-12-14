import os
import aiosql
import pugsql
from flask import Flask

HERE = os.path.dirname(__file__)
users = pugsql.module(
    os.path.join(HERE, "queries", "users/"),
)
orders = pugsql.module('queries/orders')
reports = aiosql.from_path(
    os.path.join(HERE, "reports", "r.sql"), "psycopg2"
)
app = Flask(__name__)


@app.route("/u/<int:i>")
def u(i):
    return users.find_one(id=i)


@app.route("/o/<int:i>")
def o(i):
    return orders.find_one(id=i)


@app.route("/r/<int:i>")
def r(i):
    return reports.find_one(None, id=i)
