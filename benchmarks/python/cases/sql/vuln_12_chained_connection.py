# expect: py.sql.execute@3
import sqlite3
sqlite3.connect("app.db").cursor().execute(input())
