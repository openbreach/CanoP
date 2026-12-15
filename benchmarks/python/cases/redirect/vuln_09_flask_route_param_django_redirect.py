# expect: django.redirect@7
from django.shortcuts import redirect
from flask import Flask
app = Flask(__name__)
@app.route('/run/<payload>')
def endpoint(payload):
    redirect(payload)
