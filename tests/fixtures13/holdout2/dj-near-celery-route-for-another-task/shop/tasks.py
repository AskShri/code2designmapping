from proj.celery import app
@app.task
def ping():
    return 1
@app.task
def mail():
    return 1
