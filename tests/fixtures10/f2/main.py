from fastapi import FastAPI
app = FastAPI()
v1 = FastAPI(title='v1')
app.mount('/api/v1', v1)

@v1.get('/x')
def x():
    return 1
