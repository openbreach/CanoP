# expect: CANOP-TAINT-SQL-INJECTION@6
# scope: intra
import sqlite3
from flask import request as web_request
payload = web_request.json['user']['name']
cursor.execute(payload)
