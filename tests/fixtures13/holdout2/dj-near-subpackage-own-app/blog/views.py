from django.http import JsonResponse

from .tagging.models import Tag


def tags(request):
    return JsonResponse({"tags": list(Tag.objects.values_list("name", flat=True))})
