from django.db import models

class TimestampedModel(models.Model):
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        abstract = True

class BaseItem(models.Model):
    sku = models.CharField(max_length=20)
