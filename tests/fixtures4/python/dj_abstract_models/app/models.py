from django.contrib.auth.models import AbstractUser
from django.db import models
from zcore.models import TimestampedModel, BaseItem

class Author(AbstractUser):
    bio = models.TextField(blank=True)

class Article(TimestampedModel):
    title = models.CharField(max_length=200)

class Book(BaseItem):
    title = models.CharField(max_length=100)

class Comment(models.Model):
    body = models.TextField()
