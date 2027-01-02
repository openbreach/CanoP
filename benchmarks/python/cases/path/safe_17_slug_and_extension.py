# expect: none
# scope: intra
from fastapi import APIRouter, HTTPException
from slugify import slugify
from app.settings import ALLOWED_EXTENSIONS
router = APIRouter()
@router.post("/assets")
def create(name: str, extension: str):
    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(400)
    open(f"/srv/assets/{slugify(name)}.{extension}", "wb")
