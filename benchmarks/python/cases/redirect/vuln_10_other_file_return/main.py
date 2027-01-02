# expect: flask.redirect@5
# scope: inter-file
from flask import redirect, request
from helper import next_page
redirect(next_page(request))
