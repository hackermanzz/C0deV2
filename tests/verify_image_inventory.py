"""Compare contents measured in two independently built reference images."""

import argparse
import json
import subprocess


INVENTORY = r"""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys


def output(*command):
    return subprocess.check_output(command, stderr=subprocess.STDOUT, text=True).splitlines()


paths = [*Path().glob('*.py'), Path('requirements.txt')]
for area in ('docker', 'static', 'templates'):
    paths.extend(path for path in Path(area).rglob('*') if path.is_file())
native = {}
if shutil.which('php'):
    native['php'] = output('php', '--version')[0]
    native['vld'] = output('php', '--ri', 'vld')
if shutil.which('dot'):
    native['graphviz'] = output('dot', '-V')[0]
if shutil.which('redis-server'):
    native['redis'] = output('redis-server', '--version')[0]
package_format = r'${binary:Package}\t${Version}\n'
print(json.dumps({
    'python': sys.version.split()[0],
    'debian': sorted(output('dpkg-query', '-W', '-f=' + package_format)),
    'python_packages': sorted(output(sys.executable, '-m', 'pip', 'freeze', '--all')),
    'pip_check': output(sys.executable, '-m', 'pip', 'check'),
    'native_versions': native,
    'application_files': {
        path.as_posix(): hashlib.sha256(path.read_bytes()).hexdigest() for path in sorted(paths)
    },
}, sort_keys=True))
"""


def inventory(image):
    result = subprocess.run(
        ["docker", "run", "--rm", "-i", "--network", "none", image, "python", "-"],
        input=INVENTORY, capture_output=True, check=False, text=True, timeout=60,
    )
    if result.returncode != 0:
        raise SystemExit(f"Unable to read {image}: {result.stderr.strip()}")
    return json.loads(result.stdout)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("first_image")
    parser.add_argument("second_image")
    args = parser.parse_args()
    first = inventory(args.first_image)
    second = inventory(args.second_image)
    differences = [key for key, value in first.items() if value != second[key]]
    if differences:
        raise SystemExit(f"Image inventories differ in {', '.join(differences)}")
    print(f"Matched Python {first['python']}, {len(first['debian'])} Debian packages, "
          f"{len(first['python_packages'])} Python packages, "
          f"and {len(first['application_files'])} application-file SHA-256 digests.")
    for tool, version in first["native_versions"].items():
        if isinstance(version, str):
            print(f"{tool}: {version}")
        elif tool == "vld" and any("vld support => enabled" in line for line in version):
            print("vld: enabled")
    print(*first["pip_check"], sep="\n")


if __name__ == "__main__":
    main()
