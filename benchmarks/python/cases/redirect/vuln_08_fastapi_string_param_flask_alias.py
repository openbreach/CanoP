# expect: flask.redirect@8
# scope: intra
from flask import redirect as go_to
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    go_to(payload)
