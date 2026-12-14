from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from .models import Post, Author, Tag


@admin.register(Author)
class AuthorAdmin(UserAdmin):
    pass


class PostAdmin(admin.ModelAdmin):
    list_display = ("title",)


admin.site.register(Post, PostAdmin)
admin.site.register(Tag, list_display=("name",))
