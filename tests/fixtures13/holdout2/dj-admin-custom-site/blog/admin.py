from django.contrib import admin
from .models import Post, Note
class EditorSite(admin.AdminSite):
    site_header = "Editors"
editor_site = EditorSite(name="editor")
@admin.register(Post, site=editor_site)
class PostAdmin(admin.ModelAdmin):
    pass
editor_site.register(Note)
