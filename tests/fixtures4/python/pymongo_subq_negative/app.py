from flask import Flask
import psycopg2

app = Flask(__name__)
conn = psycopg2.connect("dbname=x")
cur = conn.cursor()
first = cur.fetchall()[0]

@app.route("/z")
def z():
    return str(first.get("name"))
