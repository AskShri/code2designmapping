import requests


def fetch():
    return requests.get("https://partner.example.com/x", verify=False, timeout=5)
