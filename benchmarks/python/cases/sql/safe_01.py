# expect: none
# scope: intra
import sqlite3

cursor.execute("SELECT * FROM users WHERE id = ?", (input(),))
