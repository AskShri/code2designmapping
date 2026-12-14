from django.db import models


class Tag(models.Model):
    name = models.CharField(max_length=20)


class Entry(models.Model):
    shop_tag = models.ForeignKey("shop.Tag", on_delete=models.CASCADE)
