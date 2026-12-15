# expect: py.builtins.open@7
import builtins
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    builtins.open(payload)
