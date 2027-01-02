# expect: none
# scope: intra
from fastapi import FastAPI
from fastapi.responses import FileResponse
from app.media import Size
app = FastAPI()
@app.get('/image')
def endpoint(size: Size = Size.small):
    return FileResponse('images/' + size.value)
