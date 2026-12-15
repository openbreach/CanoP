# expect: py.shutil.copy@5
import shutil
from flask import request as web_request
payload = web_request.json['user']['name']
shutil.copy(payload, 'backup')
