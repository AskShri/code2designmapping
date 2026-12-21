import typing as t
from typing import Annotated, Optional

from fastapi import Depends

from app.deps import ItemRepo, get_item_repository
from app.repository import ItemRepository


class ItemService:
    def __init__(self, repo: Annotated[ItemRepository, Depends(get_item_repository)]):
        self.repo = repo

    def all(self):
        return self.repo.list()


class ItemService2:
    def __init__(self, repo: ItemRepository = Depends(get_item_repository)):
        self.repo = repo

    def all(self):
        return self.repo.list()


class ItemService3:
    def __init__(self, repo: ItemRepo):
        self.repo = repo

    def all(self):
        return self.repo.list()
