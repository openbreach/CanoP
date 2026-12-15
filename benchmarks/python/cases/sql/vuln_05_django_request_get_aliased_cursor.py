# expect: CANOP-TAINT-SQL-INJECTION@5
import sqlite3
def view(request):
    payload = request.GET.get('q')
    cursor.execute(payload)
