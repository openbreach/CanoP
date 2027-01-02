# expect: py.requests.get@8
# scope: intra
import requests
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    requests.get(payload)
