# expect: CANOP-TAINT-SQL-INJECTION@7
import sqlite3
from flask import Flask
app = Flask(__name__)
@app.route('/run/<payload>')
def endpoint(payload):
    connection.execute(payload)
