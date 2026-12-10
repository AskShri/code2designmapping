from django.db import models
class Post(models.Model):
    title = models.CharField(max_length=10)
class Note(models.Model):
    title = models.CharField(max_length=10)
