from typing import Sequence, Type

from rest_framework.permissions import AllowAny, BasePermission


class PublicApiMixin:
    authentication_classes: Sequence = ()
    permission_classes: Sequence[Type[BasePermission]] = (AllowAny,)
