# expect: none
# scope: intra
from pathlib import Path
from fastapi import APIRouter, UploadFile
router = APIRouter()
@router.post("/upload")
def upload(image: UploadFile):
    target = Path("/tmp/images") / Path(image.filename).name
    target.write_bytes(image.file.read())
