from django.contrib import admin
from .models import Post


class OpenSite(admin.AdminSite):
    def has_permission(self, request):
        return True


backoffice = OpenSite(name="backoffice")
backoffice.register(Post)
