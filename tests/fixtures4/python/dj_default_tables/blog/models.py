from django.db import models


class Post(models.Model):
    title = models.CharField(max_length=100)
    body = models.TextField()


class BlogComment(models.Model):
    text = models.TextField()
