# Credential replacement procedure for the token signing key (Sprint II, Secure Configuration Management)
# Maya Zeaiter
#
#   python scripts/rotate_secret.py --init     create secrets/secret_key.txt if it does not exist
#   python scripts/rotate_secret.py            rotate: new key becomes active, old key kept as "previous"
#   python scripts/rotate_secret.py --finish   drop the previous key (after TOKEN_MAX_AGE_SECONDS have passed)
#
# After each step restart the services (docker compose restart) so they load the new files.
# Only fingerprints are printed - the key itself never appears on screen or in logs.
import os
import secrets
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, ROOT)
from config import fingerprint  # noqa: E402

SECRETS_DIR = os.path.join(ROOT, "secrets")
CURRENT = os.path.join(SECRETS_DIR, "secret_key.txt")
PREVIOUS = os.path.join(SECRETS_DIR, "secret_key_previous.txt")


def read(path):
    try:
        with open(path) as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""


def write(path, value):
    os.makedirs(SECRETS_DIR, exist_ok=True)
    with open(path, "w") as f:
        f.write(value + "\n")
    os.chmod(path, 0o644)  # readable by the unprivileged container user; the folder itself is git-ignored


def main():
    current = read(CURRENT)
    if "--init" in sys.argv:
        if current:
            print(f"secret_key.txt already exists ({fingerprint(current)}); nothing to do")
            return
        write(CURRENT, secrets.token_urlsafe(48))
        write(PREVIOUS, "")
        print(f"Created secrets/secret_key.txt ({fingerprint(read(CURRENT))})")
    elif "--finish" in sys.argv:
        print(f"Removing previous key {fingerprint(read(PREVIOUS))}; tokens signed with it are now rejected")
        write(PREVIOUS, "")
    else:
        if not current:
            sys.exit("No current key. Run with --init first")
        new = secrets.token_urlsafe(48)
        write(PREVIOUS, current)
        write(CURRENT, new)
        print(f"Rotated: active key {fingerprint(new)}, previous key {fingerprint(current)} still accepted")
    print("Restart the services to load the new key:  docker compose restart")


if __name__ == "__main__":
    main()
