# expect: CANOP-TAINT-SQL-INJECTION@7
import sqlite3
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    cursor.execute(payload)
