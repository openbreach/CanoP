# expect: CANOP-TAINT-COMMAND-INJECTION@8
# scope: intra
import subprocess as process
from fastapi import FastAPI
app = FastAPI()
@app.get('/run')
def endpoint(payload: str):
    process.run(payload, shell=True)
