import typing
from typing import Annotated, TypeAlias
from fastapi import Depends, FastAPI
from api.repos import WidgetStore, GadgetStore, widget_store, gadget_store

app = FastAPI()
Widgets: TypeAlias = Annotated[WidgetStore, Depends(widget_store)]
NotAStore = Annotated[str, "x"]


@app.get("/widgets")
async def widgets(
    store: Annotated[
        WidgetStore,
        Depends(widget_store),
    ],
):
    return store.all()


@app.get("/widgets2")
def widgets2(store: Widgets):
    return store.all()


@app.get("/gadgets")
def gadgets(store: typing.Annotated[GadgetStore, Depends(gadget_store)]):
    return store.all()


@app.get("/none")
def none(store: NotAStore):
    return store.all()
