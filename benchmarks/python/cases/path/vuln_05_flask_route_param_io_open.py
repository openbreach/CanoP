# expect: py.io.open@7
import io
from flask import Flask
app = Flask(__name__)
@app.route('/run/<payload>')
def endpoint(payload):
    io.open(payload)
