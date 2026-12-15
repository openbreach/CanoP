# expect: CANOP-TAINT-SQL-INJECTION@5
import sqlite3
from flask import request as web_request
payload = web_request.args.get('q')
connection.execute(payload)
