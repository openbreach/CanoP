# expect: none
# scope: inter-file
import sqlite3
from helper import column
cursor.execute("SELECT * FROM users ORDER BY " + column(input()))
