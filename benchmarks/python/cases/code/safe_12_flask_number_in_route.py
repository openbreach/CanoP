# expect: none
# scope: intra
from flask import Flask
app = Flask(__name__)
@app.route('/run/<int:number>')
def endpoint(number):
    eval(number)
