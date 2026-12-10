# expect: none
from flask import redirect, url_for

redirect(url_for("home"))
