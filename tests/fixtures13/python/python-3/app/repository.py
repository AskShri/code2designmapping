from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Item


class ItemRepository:
    def __init__(self, session: Session):
        self.session = session

    def list(self):
        return self.session.scalars(select(Item)).all()

    def add(self, title: str):
        item = Item(title=title)
        self.session.add(item)
        self.session.commit()
        return item
