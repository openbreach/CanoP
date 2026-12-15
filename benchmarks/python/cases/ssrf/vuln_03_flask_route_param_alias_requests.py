# expect: py.requests.get@7
import requests as http_client
from flask import Flask
app = Flask(__name__)
@app.route('/run/<payload>')
def endpoint(payload):
    http_client.get(payload)
