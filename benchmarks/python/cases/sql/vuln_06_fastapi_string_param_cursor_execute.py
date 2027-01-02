# expect: CANOP-TAINT-SQL-INJECTION@8
# scope: intra
import sqlite3
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    cursor.execute(payload)
