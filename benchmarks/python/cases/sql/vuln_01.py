# expect: CANOP-TAINT-SQL-INJECTION@5
# scope: intra
import sqlite3

cursor.execute("SELECT * FROM users WHERE name = '" + input() + "'")
