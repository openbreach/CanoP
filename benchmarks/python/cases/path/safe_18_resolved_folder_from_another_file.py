# expect: none
# scope: intra
from fastapi import FastAPI
from fastapi.responses import FileResponse
from app.media import get_folder
app = FastAPI()
@app.get('/files')
def endpoint(name: str):
    path = get_folder().joinpath(name).resolve()
    if not path.is_relative_to(get_folder()):
        raise ValueError(name)
    return FileResponse(path)
