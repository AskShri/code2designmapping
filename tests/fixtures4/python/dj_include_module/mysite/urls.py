from django.contrib import admin
from django.urls import path, include
from blog import urls as blog_urls
import shop.urls
urlpatterns = [
    path("admin/", admin.site.urls),
    path("blog/", include(blog_urls)),
    path("shop/", include(shop.urls)),
]
