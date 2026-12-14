from django.http import JsonResponse
from django.shortcuts import get_object_or_404, get_list_or_404

from .models import Author, Post


def by_model(request, pk):
    post = get_object_or_404(Post, pk=pk)
    return JsonResponse({"t": post.title})


def by_manager(request, pk):
    post = get_object_or_404(Post.objects, pk=pk)
    return JsonResponse({"t": post.title})


def by_custom_manager(request, pk):
    post = get_object_or_404(Post.live, pk=pk)
    return JsonResponse({"t": post.title})


def by_queryset(request, pk):
    post = get_object_or_404(Post.objects.select_related("author"), pk=pk)
    return JsonResponse({"t": post.title})


def by_qs_var(request, pk):
    qs = Post.objects.filter(published=True)
    post = get_object_or_404(qs, pk=pk)
    return JsonResponse({"t": post.title})


def by_list(request, pk):
    posts = get_list_or_404(Post.live, author_id=pk)
    return JsonResponse({"n": len(posts)})
