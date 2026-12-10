from fastapi import APIRouter

public_router = APIRouter()
private_router = APIRouter()


@public_router.get("/ping")
def ping():
    return "pong"


@private_router.get("/me")
def me():
    return {}
