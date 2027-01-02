# expect: py.builtins.open@8
# scope: intra
import builtins
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    builtins.open(payload)
