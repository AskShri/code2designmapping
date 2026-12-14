from fastapi import APIRouter

users_router = APIRouter()


@users_router.get("/")
def list_users():
    return []


@users_router.delete("/{uid}")
def delete_user(uid: int):
    return {}
