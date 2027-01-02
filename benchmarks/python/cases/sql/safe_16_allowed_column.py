# expect: none
# scope: intra
import sqlite3
COLUMNS = {'name', 'email'}
def endpoint(cursor):
    column = input()
    if column not in COLUMNS:
        raise ValueError(column)
    cursor.execute(f'SELECT {column} FROM users')
