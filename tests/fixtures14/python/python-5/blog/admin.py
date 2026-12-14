from django.contrib import admin
from .models import Post


class BackofficeSite(admin.AdminSite):
    site_header = "Backoffice"


backoffice = BackofficeSite(name="backoffice")
backoffice.register(Post)
