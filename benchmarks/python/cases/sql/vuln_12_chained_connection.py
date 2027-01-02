# expect: py.sql.execute@4
# scope: intra
import sqlite3
sqlite3.connect("app.db").cursor().execute(input())
