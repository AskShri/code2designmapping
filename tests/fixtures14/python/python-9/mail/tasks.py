from celery import shared_task


@shared_task
def sync(user_id):
    return user_id
