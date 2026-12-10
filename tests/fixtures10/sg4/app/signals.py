from django.db.models.signals import post_save, pre_save, post_delete, pre_delete
from django.dispatch import receiver
from .models import *

@receiver(post_save, sender=User)
async def made(sender, instance, **kw):
    Profile.objects.create(user=instance)

def unrelated():
    Audit.objects.create(tag='x')
