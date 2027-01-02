# expect: none
# scope: inter-file
from flask import redirect, request
from helper import next_page
redirect(next_page(request.args.get("next")))
