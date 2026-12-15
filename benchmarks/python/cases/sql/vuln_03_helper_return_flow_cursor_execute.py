# expect: CANOP-TAINT-SQL-INJECTION@8
import sqlite3
def read_user_value():
    return input()
def forward(value):
    return value
payload = forward(read_user_value())
cursor.execute(payload)
