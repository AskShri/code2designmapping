from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from . import models


def get_user(db: Session, user_id: int):
    return db.query(models.User).filter(models.User.id == user_id).first()


def create_item(db: Session, owner_id: int):
    db_item = models.Item(owner_id=owner_id)
    db.add(db_item)
    db.commit()
    return db_item


def delete_item(db: Session, item_id: int):
    item = db.get(models.Item, item_id)
    db.delete(item)
    db.execute(delete(models.Item).where(models.Item.id == item_id))
    db.commit()


def count_users(db: Session):
    return db.scalars(select(func.count()).select_from(models.User)).all()
