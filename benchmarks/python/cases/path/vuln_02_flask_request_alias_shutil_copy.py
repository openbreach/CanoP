# expect: py.shutil.copy@5
import shutil
from flask import request as web_request
payload = web_request.args.get('q')
shutil.copy(payload, 'backup')
