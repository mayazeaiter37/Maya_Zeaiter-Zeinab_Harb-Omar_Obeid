# Credential replacement for the third-party notification provider API key (Sprint II, Enhancement 2)
# Omar Obeid
#
#   python scripts/rotate_provider_key.py --init   create secrets/notify_provider_api_key.txt if it does not exist
#   python scripts/rotate_provider_key.py          replace the key with a new random one
#
# The same secret file is mounted into the mock provider (expected key) and into the vulnerabilities and
# notifications services (key they send). With a real provider, paste the key issued by the provider into the
# file instead. Then: docker compose up -d --force-recreate notify-provider vulnerabilities-service
# notifications-service. Only fingerprints are printed; the key never appears on screen, in git or in an image.
import os
import secrets
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
sys.path.insert(0, ROOT)
from config import fingerprint  # noqa: E402

KEY_FILE = os.path.join(ROOT, "secrets", "notify_provider_api_key.txt")


def read():
    try:
        with open(KEY_FILE) as f:
            return f.read().strip()
    except FileNotFoundError:
        return ""


def write(value):
    os.makedirs(os.path.dirname(KEY_FILE), exist_ok=True)
    with open(KEY_FILE, "w") as f:
        f.write(value + "\n")
    os.chmod(KEY_FILE, 0o644)  # readable by the unprivileged container user; secrets/ is git-ignored


def main():
    old = read()
    if "--init" in sys.argv and old:
        print(f"notify_provider_api_key.txt already exists ({fingerprint(old)}); nothing to do")
        return
    write("np_" + secrets.token_urlsafe(32))
    print(f"Provider API key {'replaced' if old else 'created'}: {fingerprint(old) + ' -> ' if old else ''}"
          f"{fingerprint(read())}")
    print("Recreate the containers that use it:  docker compose up -d --force-recreate notify-provider "
          "vulnerabilities-service notifications-service")


if __name__ == "__main__":
    main()
