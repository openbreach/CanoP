# expect: py.shutil.copy@6
# scope: intra
import shutil
from flask import request as web_request
payload = web_request.args.get('q')
shutil.copy(payload, 'backup')
