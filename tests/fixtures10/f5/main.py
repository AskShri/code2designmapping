from fastapi import FastAPI
from config import settings
app = FastAPI(docs_url=settings.DOCS_URL, redoc_url=DOCS)
DOCS = None

@app.get('/x')
def x():
    return 1
