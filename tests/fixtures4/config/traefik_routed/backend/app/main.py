from fastapi import FastAPI

app = FastAPI()


@app.post("/api/login")
def login(username: str, password: str):
    return {"access_token": username}
