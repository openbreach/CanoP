# expect: none
# scope: intra
from flask import redirect, url_for

redirect(url_for("home"))
