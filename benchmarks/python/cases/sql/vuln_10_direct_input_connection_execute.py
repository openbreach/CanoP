# expect: py.sql.execute@5
# scope: intra
import sqlite3
payload = input()
connection.execute(payload)
