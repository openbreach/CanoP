# expect: none
# scope: intra
from flask import request
from sqlalchemy import select
from myapp.models import User, session
session.execute(select(User).filter_by(name=request.args["name"]))
