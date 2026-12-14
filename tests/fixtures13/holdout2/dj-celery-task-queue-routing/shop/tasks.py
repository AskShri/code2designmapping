from proj.celery import app
@app.task
def ping():
    return 1
@app.task(queue="emails")
def mail():
    return 1
@app.task
def report():
    return 1
