from django.db import models
class Order(models.Model):
    total = models.IntegerField()
class Event(models.Model):
    body = models.TextField()
