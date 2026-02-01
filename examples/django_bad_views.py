"""Django views with security issues"""
from django.http import JsonResponse
from django.views import View
from django.db import connection


# AA001: Missing LoginRequiredMixin
class UserListView(View):
    def get(self, request):
        # AA006: Using request.GET without validation
        user_id = request.GET.get('id')
        
        # AA005: SQL injection with % formatting
        cursor = connection.cursor()
        cursor.execute("SELECT * FROM users WHERE id = %s" % user_id)
        
        # AA007: Sensitive data in response
        return JsonResponse({
            'username': 'admin',
            'password_hash': '$2b$12$...',
            'secret_token': 'abc123'
        })


# AA001: No authentication on class-based view
class DataView(View):
    def post(self, request):
        # AA006: Using request.POST directly
        data = request.POST
        return JsonResponse({'status': 'ok'})


def error_view(request):
    try:
        # some code
        pass
    except Exception as e:
        # AA009: Verbose error
        return JsonResponse({
            'error': str(e),
            'detail': e.__class__.__name__
        })
