import requests


def ping():
    return requests.get("http://partner.example.com/ping", timeout=5)
