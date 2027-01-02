# expect: flask.redirect@5
# scope: intra
from flask import redirect, request

redirect(request.args.get("next"))
