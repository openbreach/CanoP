# expect: CANOP-TAINT-SQL-INJECTION@7
# scope: inter-function
import sqlite3
def consume(value):
    cursor.execute(value)
def handler():
    consume(input())
