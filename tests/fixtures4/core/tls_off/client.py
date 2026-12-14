import requests


def fetch_rates():
    return requests.get("https://rates.example.com/v1/latest", verify=False, timeout=5)


def fetch_status():
    return requests.get("https://status.example.com/v1/ok", timeout=5)
