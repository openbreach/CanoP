# expect: py.requests.get@7
import requests
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    requests.get(payload)
