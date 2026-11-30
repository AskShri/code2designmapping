import requests
from flask import Flask

app = Flask(__name__)


@app.route("/status")
def status():
    r = requests.get("https://api.example.com/health", verify=False)
    return r.text


if __name__ == "__main__":
    app.run(debug=True)
