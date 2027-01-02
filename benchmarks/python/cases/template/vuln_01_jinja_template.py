# expect: jinja2.template@4
# scope: intra
from jinja2 import Template
Template('Hello ' + input()).render()
