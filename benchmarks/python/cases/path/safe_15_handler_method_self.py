# expect: none
# scope: intra
import shutil
from fastapi import APIRouter
router = APIRouter()
class Maintenance:
    @router.post("/clean")
    def clean(self):
        shutil.rmtree(self.folders.temporary)
