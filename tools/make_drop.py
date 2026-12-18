"""Make an encrypted drop for /drop/.

Usage: python3 tools/make_drop.py input.json [minutes]
input.json: {"items": [{"title": "...", "text": "..."}]}
Writes drop/data.json (replacing any earlier drop) and prints the unlock code.
Only ciphertext is written; the code is never stored anywhere.
"""
import base64, json, os, secrets, sys, time
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"  # no 0/O, 1/I/L
ITER = 600_000

src = sys.argv[1]
minutes = int(sys.argv[2]) if len(sys.argv) > 2 else 30
payload = json.load(open(src, encoding="utf-8"))
expires = int((time.time() + minutes * 60) * 1000)
payload["expires"] = expires

raw = "".join(secrets.choice(ALPHABET) for _ in range(12))
code = "-".join(raw[i:i + 4] for i in range(0, 12, 4))

salt, iv = os.urandom(16), os.urandom(12)
key = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITER).derive(raw.encode())
ct = AESGCM(key).encrypt(iv, json.dumps(payload).encode("utf-8"), None)

b = lambda x: base64.b64encode(x).decode()
out = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "drop", "data.json")
json.dump({"v": 1, "expires": expires, "iter": ITER, "salt": b(salt), "iv": b(iv), "ct": b(ct)}, open(out, "w"))
print(code)
