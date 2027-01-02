# expect: none
# scope: intra
import subprocess
subprocess.run(['ls'])
job = create_job()
job.run(input())
