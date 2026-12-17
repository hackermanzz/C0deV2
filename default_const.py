import subprocess
import re

output = subprocess.check_output("php /app/code_visualizer/default_const.php", shell=True)
output_list = output.split(b'<br>')
with open('const.txt', 'wb') as file:
    for item in output_list:
        if item.startswith(b'branch') or item.startswith(b'path'):
            continue
        else:
            file.write(item+b'\n')
