"""Lock the Tech Ops Training Lab pages behind one access code.

Readable source lives in src/ (git-ignored, never pushed). Locked output in the repo:
  lock.json      salt + iteration count (public; not secret)
  lock.js        the gate that every locked page loads
  <page>.html    small gate page with no content
  <page>.enc     the page and its CSS/JS, encrypted (AES-GCM, key = PBKDF2-SHA256 of the code)

  python3 tools/lock.py unpack CODE   # rebuild src/ from the .enc files (do this first in a fresh clone)
  python3 tools/lock.py lock CODE     # encrypt src/ into the repo, same salt (people stay unlocked)
  python3 tools/lock.py rekey CODE    # new code: new salt, everyone must enter the new code

Codes ignore case, spaces and dashes. Images, /learn-more/ and /drop/ are not locked.
"""
import base64, html, json, os, re, secrets, sys
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SRC = os.path.join(ROOT, "src")
ITER = 600_000
# page (repo path) -> extra files bundled with it (same folder)
PAGES = {
    "index.html": [],
    "localizer/index.html": ["style.css", "app.js", "zonebox.js", "lessons.js", "fit.js", "scorm.js"],
    "glideslope/index.html": ["style.css", "app.js", "zonebox.js", "lessons.js", "fit.js", "scorm.js"],
    "tacan/index.html": ["style.css", "hsi.js", "app.js", "zonebox.js", "lessons.js", "fit.js", "scorm.js"],
    "dme/index.html": ["style.css", "app.js", "zonebox.js", "lessons.js", "fit.js", "scorm.js"],
    "evsg1000/index.html": ["style.css", "app.js", "lessons.js", "fit.js", "scorm.js", "README.md"],
    "evsg1000/jobaid.html": [],
    "ilscalc/index.html": ["style.css", "calcs.js", "app.js", "scorm.js"],
    "ilscalc/formulas.html": ["calcs.js"],
    "roles/index.html": ["styles.css", "fit.js", "scorm.js", "orders.js", "course.js", "art.js", "app.js"],
    "fly-the-ils/index.html": ["fonts.css", "style.css", "flight.js", "look32.js", "app.js", "README.md"],
    "mathrefresher/index.html": ["style.css", "math.js", "fit.js", "app.js", "zonebox.js", "scorm.js", "lessons.js"],
}
norm = lambda s: re.sub(r"[^A-Z0-9]", "", s.upper())
b = lambda x: base64.b64encode(x).decode()
p = lambda *a: os.path.join(ROOT, *a)


def key_for(code, salt, it):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=it).derive(norm(code).encode())


def cfg():
    return json.load(open(p("lock.json")))


SHELL = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="robots" content="noindex, nofollow, noarchive">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>
:root{{--bg:#eef1f5;--panel:#fff;--ink:#1b2430;--muted:#5b6675;--line:#d5dbe3;--title:#1F3264}}
*{{box-sizing:border-box}}
body{{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.45}}
header{{background:var(--panel);border-bottom:1px solid var(--line)}}
.brandrow{{max-width:960px;margin:0 auto;padding:12px 20px;display:flex;align-items:center;gap:18px}}
.brandrow img{{display:block;height:46px;width:auto}}
.brandrow h1{{margin:0;padding-left:18px;border-left:1px solid var(--line);font-size:1.7rem;line-height:1.1;color:var(--title)}}
main{{max-width:960px;margin:0 auto;padding:28px 20px 40px}}
.gate{{max-width:520px;margin:40px auto;background:var(--panel);border:1px solid var(--line);border-top:5px solid var(--title);border-radius:12px;padding:24px 26px}}
.gate h2{{margin:0 0 8px;color:var(--title);font-size:1.3rem}}
.gate p{{margin:0 0 16px}}
.gate form{{display:flex;flex-wrap:wrap;gap:10px}}
.gate label{{flex-basis:100%;font-weight:600}}
.gate input{{font:16px system-ui,sans-serif;min-height:44px;padding:0 14px;border:1px solid var(--line);border-radius:9px;flex:1 1 220px}}
.gate button{{font:700 15px system-ui,sans-serif;min-height:44px;padding:0 20px;border:0;border-radius:9px;background:var(--title);color:#fff;cursor:pointer}}
.gate button:hover{{background:#2a437f}}
.gate input:focus-visible,.gate button:focus-visible{{outline:3px solid #7aa7e6;outline-offset:2px}}
#gmsg{{min-height:1.5em;margin:12px 0 0;color:#a4262c;font-weight:600}}
</style>
</head>
<body>
<header><div class="brandrow">
  <img src="{root}glideslope/faa-logo.png" alt="FAA logo" height="46">
  <h1>Tech Ops Training Lab</h1>
</div></header>
<main>
  <section class="gate" id="gate" aria-labelledby="gh" hidden>
    <h2 id="gh">Access required</h2>
    <p>This site is for invited viewers. Contact <strong>Gary Sharp</strong> for the access code.</p>
    <form id="gf" autocomplete="off">
      <label for="gcode">Access code</label>
      <input id="gcode" type="text" spellcheck="false" autocapitalize="none" required>
      <button type="submit">Enter</button>
    </form>
    <p id="gmsg" role="alert"></p>
  </section>
  <noscript><p>JavaScript is needed to open this site.</p></noscript>
</main>
<script src="{root}lock.js" data-root="{root}" data-bundle="{bundle}"></script>
</body>
</html>
"""


def lock(code, new_salt):
    if new_salt or not os.path.exists(p("lock.json")):
        json.dump({"v": 1, "iter": ITER, "salt": b(os.urandom(16))}, open(p("lock.json"), "w"))
    c = cfg()
    key = AESGCM(key_for(code, base64.b64decode(c["salt"]), c["iter"]))
    for page, extras in PAGES.items():
        folder, name = os.path.split(page)
        files = {}
        for f in [name] + extras:
            files[f] = open(os.path.join(SRC, folder, f), encoding="utf-8").read()
            if f != name and os.path.exists(p(folder, f)):
                os.remove(p(folder, f))  # readable copy no longer served
        iv = os.urandom(12)
        ct = key.encrypt(iv, json.dumps(files).encode("utf-8"), None)
        enc = name.rsplit(".", 1)[0] + ".enc"
        json.dump({"v": 1, "page": name, "iv": b(iv), "ct": b(ct)}, open(p(folder, enc), "w"))
        t = re.search(r"<title>(.*?)</title>", files[name], re.S)
        root = "../" * page.count("/")
        open(p(page), "w", encoding="utf-8").write(SHELL.format(title=t.group(1).strip() if t else "Tech Ops Training Lab", root=root, bundle=enc))
    print("locked", len(PAGES), "pages")


def unpack(code):
    c = cfg()
    key = AESGCM(key_for(code, base64.b64decode(c["salt"]), c["iter"]))
    for page in PAGES:
        folder, name = os.path.split(page)
        d = json.load(open(p(folder, name.rsplit(".", 1)[0] + ".enc")))
        files = json.loads(key.decrypt(base64.b64decode(d["iv"]), base64.b64decode(d["ct"]), None))
        os.makedirs(os.path.join(SRC, folder), exist_ok=True)
        for f, text in files.items():
            open(os.path.join(SRC, folder, f), "w", encoding="utf-8").write(text)
    print("unpacked to src/")


cmd, code = sys.argv[1], sys.argv[2]
{"lock": lambda: lock(code, False), "rekey": lambda: lock(code, True), "unpack": lambda: unpack(code)}[cmd]()
