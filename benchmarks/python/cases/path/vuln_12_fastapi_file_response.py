# expect: fastapi.file_response@8
# scope: intra
from fastapi import FastAPI
from fastapi.responses import FileResponse
app = FastAPI()
@app.get('/files')
def endpoint(*, name: str):
    return FileResponse('files/' + name)
