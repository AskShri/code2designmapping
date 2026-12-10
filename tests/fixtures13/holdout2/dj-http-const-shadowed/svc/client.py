import requests
API = "https://api.stripe.com/v1"
class Base:
    TOKEN_URL = "https://login.example.org/token"
class Github(Base):
    def token(self):
        return requests.post(self.TOKEN_URL)
def charge():
    return requests.get(API)
def other():
    return requests.get(Github.TOKEN_URL)
def shadow():
    API = compute()
    return requests.get(API)
