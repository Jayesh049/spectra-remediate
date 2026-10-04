# Fixtures for Django settings (coverage wave 2): debug, cookies, CORS and the secret key.
import os

# ruleid: aise.generic.crypto.hardcoded-key
SECRET_KEY = "django-insecure-placeholder-0000000000"

# ruleid: aise.generic.config.error-details-exposed
DEBUG = True

ALLOWED_HOSTS = ["*"]
INSTALLED_APPS = ["django.contrib.auth", "corsheaders"]
MIDDLEWARE = ["corsheaders.middleware.CorsMiddleware"]
ROOT_URLCONF = "site.urls"

# ruleid: aise.generic.config.cors-any-origin-credentials
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

# ruleid: aise.generic.config.insecure-cookie
SESSION_COOKIE_SECURE = False
# ok: aise.generic.config.insecure-cookie
CSRF_COOKIE_HTTPONLY = True

# ok: aise.generic.crypto.hardcoded-key
DATABASE_PASSWORD_ENV = os.environ.get("DATABASE_PASSWORD")
