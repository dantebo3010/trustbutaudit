"""A fake scanner for runner tests. Usage: fake_scanner.py MODE [OUT_DIR]"""

import json
import os
import sys
import time
from pathlib import Path

JSON = '[{"id": "X1"}]'


def main() -> int:
    mode = sys.argv[1]
    if mode == "ok":
        print(JSON)
    elif mode == "file":
        (Path(sys.argv[2]) / "output").write_text(JSON)
        print("ignored stdout")
    elif mode == "crash":
        print("SECRET-IN-STDOUT")
        sys.stderr.write("boom: something broke\n")
        return 2
    elif mode == "tokens":
        sys.stderr.write("starting\n")
        sys.stderr.write(
            "auth failed for ghp_abcdefghijklmnopqrstuvwx1234567890 at host " + "y" * 300 + "\n\n"
        )
        return 2
    elif mode == "leaks":
        print(JSON)
        return 1
    elif mode == "sleep":
        time.sleep(5)
    elif mode == "cwd":
        print(json.dumps({"cwd": os.getcwd()}))
    elif mode == "garbage":
        print("not json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
