# expect: markupsafe.markup@6
# scope: inter-file
from flask import request
from markupsafe import Markup
from helper import bold
Markup(bold(request.args["name"]))
