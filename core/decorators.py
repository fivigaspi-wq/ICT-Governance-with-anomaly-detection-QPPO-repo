from functools import wraps

from django.contrib.auth.decorators import login_required, user_passes_test
from django.shortcuts import redirect


def _is_admin(user):
    return user.is_authenticated and getattr(user, "role", None) == "admin"


def _is_field_user(user):
    return user.is_authenticated and getattr(user, "role", None) == "user"


def admin_required(view_func):
    """
    Decorator for views that require an authenticated admin user.
    Always combined with login_required.
    """

    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return login_required(view_func)(request, *args, **kwargs)
        if not _is_admin(request.user):
            return redirect("user-dashboard")
        return view_func(request, *args, **kwargs)

    return _wrapped_view


def field_user_required(view_func):
    """
    Decorator for views that require an authenticated field user.
    Always combined with login_required.
    """

    @wraps(view_func)
    def _wrapped_view(request, *args, **kwargs):
        if not request.user.is_authenticated:
            return login_required(view_func)(request, *args, **kwargs)
        if not _is_field_user(request.user):
            return redirect("admin-dashboard")
        return view_func(request, *args, **kwargs)

    return _wrapped_view

