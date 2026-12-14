from django.db import models

class Stamped(models.Model):
    created = models.DateTimeField(auto_now_add=True)
    class Meta:
        abstract = True

class Order(Stamped):
    total = models.DecimalField(max_digits=9, decimal_places=2)

class Product(models.Model):
    name = models.CharField(max_length=100)
