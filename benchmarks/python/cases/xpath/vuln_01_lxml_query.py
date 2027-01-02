# expect: lxml.xpath@7
# scope: intra
from flask import request
from lxml import etree
tree = etree.parse('users.xml')
name = request.args['name']
tree.xpath(f"//user[@name='{name}']")
