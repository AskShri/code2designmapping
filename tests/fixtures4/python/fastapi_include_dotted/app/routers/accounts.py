from fastapi import APIRouter

router = APIRouter()


@router.get("/")
def list_accounts():
    return []


@router.patch("/{aid}")
def rename(aid: int):
    return {}
