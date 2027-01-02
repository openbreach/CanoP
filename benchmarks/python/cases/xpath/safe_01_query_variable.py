# expect: none
# scope: intra
from lxml import etree
tree = etree.parse('users.xml')
tree.xpath('//user[@name=$name]', name=input())
