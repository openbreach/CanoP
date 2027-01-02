# expect: none
# scope: intra
from pathlib import Path
from fastapi import APIRouter, HTTPException, UploadFile
router = APIRouter()
BACKUPS = Path("/srv/backups")
@router.post("/upload")
def upload(archive: UploadFile):
    target = BACKUPS / archive.filename
    if target.resolve().parent != BACKUPS.resolve():
        raise HTTPException(400)
    target.write_bytes(archive.file.read())
