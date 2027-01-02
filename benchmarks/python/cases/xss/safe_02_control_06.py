# expect: none
# scope: intra
from flask import render_template_string
unused = input()
render_template_string('<p>fixed</p>')
