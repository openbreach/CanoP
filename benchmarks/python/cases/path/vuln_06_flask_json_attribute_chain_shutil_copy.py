# expect: py.shutil.copy@6
# scope: intra
import shutil
from flask import request as web_request
payload = web_request.json['user']['name']
shutil.copy(payload, 'backup')
