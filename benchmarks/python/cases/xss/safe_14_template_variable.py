# expect: none
# scope: intra
from flask import Flask, render_template, request
app = Flask(__name__)
@app.route('/page')
def endpoint():
    return render_template('page.html', name=request.args['name'])
