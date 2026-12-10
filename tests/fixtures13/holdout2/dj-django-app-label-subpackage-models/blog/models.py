from django.db import models

from .tagging.models import Tag  # noqa


class Entry(models.Model):
    title = models.CharField(max_length=100)
