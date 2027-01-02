# expect: py.io.open@8
# scope: intra
import io
from flask import Flask
app = Flask(__name__)
@app.route('/run/<payload>')
def endpoint(payload):
    io.open(payload)
