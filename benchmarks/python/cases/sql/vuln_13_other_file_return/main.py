# expect: py.sql.execute@5
# scope: inter-file
import sqlite3
from helper import user_query
cursor.execute(user_query(input()))
