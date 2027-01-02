# expect: fastapi.redirect_response@8
# scope: intra
from fastapi import FastAPI
from fastapi.responses import RedirectResponse
app = FastAPI()
@app.get('/login')
def endpoint(target: str):
    return RedirectResponse(url=target)
