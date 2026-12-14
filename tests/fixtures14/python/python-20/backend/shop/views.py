from django.http import JsonResponse


def cart(request):
    return JsonResponse({"cart": request.session.get("cart")})
