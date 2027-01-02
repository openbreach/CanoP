# expect: none
# scope: intra
import sqlite3
connection = sqlite3.connect('app.db')
connection.executemany('INSERT INTO users VALUES (?)', [(input(),)])
