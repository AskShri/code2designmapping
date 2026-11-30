from django.db import connection
from django.http import JsonResponse
from .models import Post, BlogComment


def list_posts(request):
    return JsonResponse({"p": list(Post.objects.values())})


def raw_posts(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT title FROM blog_post WHERE id = %s", [1])
        return JsonResponse({"t": cursor.fetchone()})


def update_post(request):
    Post.objects.filter(title="x").update(body=request.POST["b"])
    return JsonResponse({})


def detail(request, pk):
    p = Post.objects.select_related("author").get(pk=pk)
    return JsonResponse({"t": p.title, "n": BlogComment.objects.count()})


def raw_comments(request):
    with connection.cursor() as cursor:
        cursor.execute("SELECT text FROM blog_blogcomment")
        return JsonResponse({"c": cursor.fetchall()})
