# expect: CANOP-TAINT-SQL-INJECTION@6
import sqlite3
def consume(value):
    cursor.execute(value)
def handler():
    consume(input())
