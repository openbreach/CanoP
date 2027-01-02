# expect: CANOP-TAINT-CODE-INJECTION@5
# scope: intra
from flask import request as web_request
payload = web_request.args.get('q')
eval(payload)
