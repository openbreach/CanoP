# helper
import os
def upload_path(name):
    return os.path.join("/srv/uploads", os.path.basename(name))
