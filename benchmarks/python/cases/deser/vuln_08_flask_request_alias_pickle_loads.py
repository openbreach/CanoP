# expect: py.pickle@5
import pickle
from flask import request as web_request
payload = web_request.args.get('q')
pickle.loads(payload)
