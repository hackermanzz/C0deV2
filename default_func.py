import subprocess
import re

output = subprocess.check_output("php /app/code_visualizer/default_func.php", shell=True)
matches = re.findall(rb'\[([^\]]*)\]', output)
with open('funcs.txt', 'wb') as file:
    for item in matches:
        file.write(item+b'\n')

