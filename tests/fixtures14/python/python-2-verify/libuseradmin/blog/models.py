from django.contrib.auth.models import AbstractUser
from django.db import models


class Author(AbstractUser):
    bio = models.TextField()


class Tag(models.Model):
    name = models.CharField(max_length=20)


class Post(models.Model):
    title = models.CharField(max_length=100)
    author = models.ForeignKey("blog.Author", on_delete=models.CASCADE)
    tags = models.ManyToManyField(Tag)
