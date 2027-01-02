# expect: CANOP-TAINT-SQL-INJECTION@5
# scope: intra
import sqlite3
payload = input()
connection.execute(payload)
