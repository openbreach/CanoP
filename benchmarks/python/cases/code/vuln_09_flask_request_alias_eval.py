# expect: CANOP-TAINT-CODE-INJECTION@4
from flask import request as web_request
payload = web_request.args.get('q')
eval(payload)
