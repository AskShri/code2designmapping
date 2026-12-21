from sqlalchemy import select
from sqlalchemy.orm import Session
from api.models import Widget, Gadget


class WidgetStore:
    def __init__(self, s: Session):
        self.s = s

    def all(self):
        return self.s.scalars(select(Widget)).all()


class GadgetStore:
    def __init__(self, s: Session):
        self.s = s

    def all(self):
        return self.s.scalars(select(Gadget)).all()


def widget_store() -> WidgetStore:
    return WidgetStore(None)


def gadget_store() -> GadgetStore:
    return GadgetStore(None)
