# expect: none
# scope: intra
from lxml import etree
tree = etree.parse('users.xml')
number = int(input())
tree.xpath(f'//user[{number}]')
