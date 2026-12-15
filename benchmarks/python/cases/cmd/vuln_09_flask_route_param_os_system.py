# expect: CANOP-TAINT-COMMAND-INJECTION@7
import os
from flask import Flask
app = Flask(__name__)
@app.route('/run/<payload>')
def endpoint(payload):
    os.system(payload)
