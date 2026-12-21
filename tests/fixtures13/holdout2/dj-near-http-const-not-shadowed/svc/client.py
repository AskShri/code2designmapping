import requests
API = "https://api.stripe.com/v1"
def charge(payload):
    if API == "":
        return None
    options = {"API": 1}
    return requests.get(API, params=options)
