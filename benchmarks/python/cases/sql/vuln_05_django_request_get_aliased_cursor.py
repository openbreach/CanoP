# expect: py.sql.execute@6
# scope: intra
import sqlite3
def view(request):
    payload = request.GET.get('q')
    cursor.execute(payload)
