"""Pytest bootstrap configuring a minimal self-contained Django + DRF environment."""

from __future__ import annotations

import django
from django.conf import settings
from django.core.cache import caches

if not settings.configured:
    settings.configure(
        DEBUG=False,
        SECRET_KEY="drf-paymos-auth-test-only-django-secret-key",
        ALLOWED_HOSTS=["testserver", "localhost", "127.0.0.1"],
        INSTALLED_APPS=[
            "django.contrib.contenttypes",
            "django.contrib.auth",
            "rest_framework",
        ],
        MIDDLEWARE=[],
        DATABASES={
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": ":memory:",
            }
        },
        CACHES={
            "default": {
                "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                "LOCATION": "drf-paymos-auth-test-default",
            },
            "secondary": {
                "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
                "LOCATION": "drf-paymos-auth-test-secondary",
            },
        },
        REST_FRAMEWORK={
            "DEFAULT_AUTHENTICATION_CLASSES": [],
            "DEFAULT_PERMISSION_CLASSES": [],
            "UNAUTHENTICATED_USER": None,
            "UNAUTHENTICATED_TOKEN": None,
        },
        USE_TZ=True,
        TIME_ZONE="UTC",
        ROOT_URLCONF="tests.test_drf_authentication_and_views",
    )
    django.setup()

import pytest  # noqa: E402

from drf_paymos_auth import reset_default_replay_store  # noqa: E402


@pytest.fixture(autouse=True)
def _clean_state_between_tests() -> None:
    reset_default_replay_store()
    caches["default"].clear()
    caches["secondary"].clear()
    yield
    reset_default_replay_store()
    caches["default"].clear()
    caches["secondary"].clear()
