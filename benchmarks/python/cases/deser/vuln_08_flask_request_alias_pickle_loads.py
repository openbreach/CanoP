# expect: py.pickle@6
# scope: intra
import pickle
from flask import request as web_request
payload = web_request.args.get('q')
pickle.loads(payload)
