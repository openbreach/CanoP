# expect: flask.redirect@7
from flask import redirect as go_to
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    go_to(payload)
