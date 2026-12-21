"""Time extraction of one reviewed, three-line PHP source across fresh workspaces."""

import json
import os
import statistics
import tempfile
import time
from pathlib import Path

from codevisor.pipeline.backend import extract_files

SAMPLE = "<?php\nfunction twice($n) { return $n + $n; }\necho twice(2);\n"


def main():
    durations = []
    original = Path.cwd()
    for _ in range(7):
        with tempfile.TemporaryDirectory() as temporary:
            try:
                os.chdir(temporary)
                directory = Path("uploads/user_upload/sample")
                directory.mkdir(parents=True)
                source = directory / "main.php"
                source.write_text(SAMPLE, encoding="utf-8")
                start = time.perf_counter()
                extract_files(str(source))
                durations.append(time.perf_counter() - start)
                functions = json.loads((directory / "functions.json").read_text())["function"]
                assert [f["Name"] for f in functions] == ["sample/main", "twice"]
                assert functions[0]["Depends"] == [["twice", functions[1]["ID"]]]
            finally:
                os.chdir(original)
    print("Seven extraction times in milliseconds:", [round(t * 1000, 2) for t in durations])
    print("Median milliseconds:", round(statistics.median(durations) * 1000, 2))


if __name__ == "__main__":
    main()
