# expect: CANOP-TAINT-SQL-INJECTION@4
import sqlite3

cursor.execute("SELECT * FROM users WHERE name = '" + input() + "'")
