from django.http import JsonResponse

from .services import GoogleLoginFlowService


def callback(request):
    service = GoogleLoginFlowService()
    tokens = service.get_tokens(request.GET["code"])
    return JsonResponse(service.get_user_info(tokens["access_token"]))
