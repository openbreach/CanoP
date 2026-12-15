# expect: CANOP-TAINT-SQL-INJECTION@4
import sqlite3
payload = input()
connection.execute(payload)
