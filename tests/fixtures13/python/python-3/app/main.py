from typing import Annotated

from fastapi import Depends, FastAPI

from app.deps import ItemRepo, get_item_repository
from app.repository import ItemRepository

app = FastAPI()


@app.get("/items")
def list_items(repo: Annotated[ItemRepository, Depends(get_item_repository)]):
    return repo.list()


@app.post("/items")
def create_item(title: str, repo: ItemRepo):
    return repo.add(title)


@app.get("/items-old")
def list_items_old(repo: ItemRepository = Depends(get_item_repository)):
    return repo.list()
