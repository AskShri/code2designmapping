from fastapi import FastAPI, Depends, HTTPException

app = FastAPI()


def require_auth():
    raise HTTPException(status_code=401)


@app.get("/items", dependencies=[Depends(require_auth)])
def list_items():
    return []
