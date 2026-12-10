from django.contrib import admin
from .models import Post, Note
@admin.register(Post, site=admin.site)
class PostAdmin(admin.ModelAdmin):
    pass
