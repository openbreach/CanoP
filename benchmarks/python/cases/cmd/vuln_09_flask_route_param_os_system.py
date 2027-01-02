# expect: CANOP-TAINT-COMMAND-INJECTION@8
# scope: intra
import os
from flask import Flask
app = Flask(__name__)
@app.route('/run/<payload>')
def endpoint(payload):
    os.system(payload)
