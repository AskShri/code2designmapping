import typing as t
from typing import Annotated

import typing_extensions
from fastapi import Depends, FastAPI

from app.deps import ItemRepo, get_item_repository
from app.repository import ItemRepository
from app.service import ItemService, ItemService2, ItemService3

app = FastAPI()



@app.get("/items")
def list_items(repo: Annotated[ItemRepository, Depends(get_item_repository)]):
    return repo.list()


@app.get("/items-t")
def list_items_t(repo: t.Annotated[ItemRepository, Depends(get_item_repository)]):
    return repo.list()


@app.get("/items-te")
def list_items_te(repo: typing_extensions.Annotated[ItemRepository, Depends(get_item_repository)]):
    return repo.list()


@app.get("/items-312")
def list_items_312(repo: "ItemRepo"):
    return repo.list()


@app.get("/svc1")
def svc1(svc: Annotated[ItemService, Depends()]):
    return svc.all()


@app.get("/svc2")
def svc2(svc: Annotated[ItemService2, Depends()]):
    return svc.all()


@app.get("/svc3")
def svc3(svc: Annotated[ItemService3, Depends()]):
    return svc.all()
