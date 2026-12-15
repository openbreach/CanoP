# expect: CANOP-TAINT-COMMAND-INJECTION@7
import subprocess as process
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    process.run(payload, shell=True)
