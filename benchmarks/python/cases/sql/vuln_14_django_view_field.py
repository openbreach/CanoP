# expect: py.sql.execute@10
# scope: inter-function
from django.db import connection
from django.views import View
class Users(View):
    def name(self):
        return self.request.GET['name']
    def get(self, request):
        with connection.cursor() as cursor:
            cursor.execute("SELECT * FROM users WHERE name = '" + self.name() + "'")
