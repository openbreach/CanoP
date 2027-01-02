# expect: py.sql.execute.inferred@5
# scope: intra
from flask import request
from myapp.db import get_cursor
get_cursor().execute("SELECT * FROM users WHERE name = " + request.args["name"])
