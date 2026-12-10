from django.db import models

class User(models.Model):
    name = models.CharField(max_length=10)
    create_time = models.DateTimeField()

class Profile(models.Model):
    user = models.OneToOneField(User, on_delete=models.CASCADE)

class Audit(models.Model):
    tag = models.CharField(max_length=10)

class Article(models.Model):
    title = models.CharField(max_length=10)
