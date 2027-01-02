# expect: none
# scope: intra
import shutil
from fastapi import APIRouter
from pydantic import UUID4
router = APIRouter()
@router.delete("/events/{event_id}")
def delete(event_id: UUID4):
    shutil.rmtree(f"/srv/events/{event_id}")
