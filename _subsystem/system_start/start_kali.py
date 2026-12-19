"""Start the installed Kali Linux WSL distribution."""

import subprocess
import sys


def main() -> int:
    try:
        result = subprocess.run(
            ["wsl.exe", "--distribution", "kali-linux", "--exec", "/bin/true"],
            check=False,
        )
    except OSError as exc:
        print(f"Could not start Kali Linux: {exc}", file=sys.stderr)
        return 1

    if result.returncode:
        print(
            f"Could not start Kali Linux (WSL exit code {result.returncode}).",
            file=sys.stderr,
        )
        return result.returncode

    print("Kali Linux started. WSL may stop it automatically when idle.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
