# expect: flask.redirect@4
from flask import redirect, request

redirect(request.args.get("next"))
