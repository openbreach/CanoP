# expect: none
# scope: intra
import sqlite3
query = 'SELECT * FROM users WHERE id = ?'
cursor.execute(query, (input(),))
