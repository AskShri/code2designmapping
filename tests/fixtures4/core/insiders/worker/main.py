import time
import requests


def tick():
    requests.get("https://status.example.com/ping")


if __name__ == "__main__":
    while True:
        tick()
        time.sleep(60)
