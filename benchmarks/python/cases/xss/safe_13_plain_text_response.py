# expect: none
# scope: intra
from flask import Flask, Response, request
app = Flask(__name__)
@app.route('/text')
def endpoint():
    return Response(request.args['name'], mimetype='text/plain')
