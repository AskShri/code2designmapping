from celery import shared_task
from .models import Feed


@shared_task
def sync(feed_id):
    Feed.objects.filter(id=feed_id).update(url="x")


@shared_task(ignore_result=True)
def cleanup():
    Feed.objects.filter(url="").delete()
