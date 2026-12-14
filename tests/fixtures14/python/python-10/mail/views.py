from django.http import JsonResponse
from proj.celery import app
from .tasks import sync


def resync(request):
    sync.delay(request.user.id)
    return JsonResponse({})


def remote(request):
    app.send_task("feeds.tasks.sync", args=[1])
    return JsonResponse({})
