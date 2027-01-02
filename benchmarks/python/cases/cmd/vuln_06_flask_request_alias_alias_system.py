# expect: CANOP-TAINT-COMMAND-INJECTION@6
# scope: intra
import os as operating_system
from flask import request as web_request
payload = web_request.args.get('q')
operating_system.system(payload)
