# expect: none
# scope: intra
from pathlib import Path
from fastapi import APIRouter, HTTPException
router = APIRouter()
ALLOWED = [Path("/srv/backups"), Path("/srv/exports")]
@router.get("/download")
def download(name: str):
    path = Path(name).resolve()
    if not any(path.is_relative_to(folder) for folder in ALLOWED):
        raise HTTPException(400)
    return path.read_bytes()
