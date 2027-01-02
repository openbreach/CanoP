# expect: lxml.xpath.compile@4
# scope: intra
from lxml.etree import XPath
XPath('//user[' + input() + ']')
