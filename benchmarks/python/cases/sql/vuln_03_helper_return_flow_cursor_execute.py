# expect: CANOP-TAINT-SQL-INJECTION@9
# scope: inter-function
import sqlite3
def read_user_value():
    return input()
def forward(value):
    return value
payload = forward(read_user_value())
cursor.execute(payload)
