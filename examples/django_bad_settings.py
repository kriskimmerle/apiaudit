"""Django settings with security issues"""

# AA003: Debug mode enabled
DEBUG = True

# AA002: Wildcard CORS
CORS_ORIGIN_ALLOW_ALL = True

# AA008: Session cookie not secure
SESSION_COOKIE_SECURE = False

# AA010: CSRF not configured properly
CSRF_COOKIE_SECURE = False

ALLOWED_HOSTS = ['*']

DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.sqlite3',
        'NAME': 'db.sqlite3',
    }
}

# Missing security middleware
MIDDLEWARE = [
    'django.middleware.common.CommonMiddleware',
]
