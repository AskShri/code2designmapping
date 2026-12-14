from django.http import JsonResponse
from .models import Tag


def tags(request):
    return JsonResponse({"t": list(Tag.objects.values_list("name", flat=True))})
