from fastapi import FastAPI
from config import settings
app = FastAPI(**settings.fastapi_kwargs)

@app.get('/x')
def x():
    return 1
