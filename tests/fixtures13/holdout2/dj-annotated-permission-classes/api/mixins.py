from typing import Sequence, Type

from rest_framework.authentication import BaseAuthentication, SessionAuthentication
from rest_framework.permissions import BasePermission, IsAuthenticated


class ApiAuthMixin:
    authentication_classes: Sequence[Type[BaseAuthentication]] = [SessionAuthentication]
    permission_classes: Sequence[Type[BasePermission]] = (IsAuthenticated,)
