# expect: elementpath.select@4
# scope: intra
import elementpath
elementpath.select(tree, path='//user/' + input())
