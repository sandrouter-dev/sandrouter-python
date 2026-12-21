"""Desktop sandboxes: a Linux desktop an agent can see and drive, and a person can open in a browser.

    import sandrouter
    from sandrouter.desktop import Desktop

    sr = sandrouter.Client()
    with Desktop.create(sr) as d:            # the sandbox is deleted on exit
        print(d.viewer_url())               # open in any browser (noVNC)
        d.click(60, 14)                     # Applications menu
        open("screen.png", "wb").write(d.screenshot())

The desktop image (XFCE, Firefox, Chromium, TigerVNC, noVNC) is the public
third-party image DESKTOP_IMAGE, run as any customer image. Control runs
in the sandbox: a small helper (ctypes on the image's libX11/libXtst) is
uploaded and called through exec, so it needs no packages and no network.
Experimental: the API may change.
"""

import re
import secrets
import urllib.parse
from typing import Any, Optional, Tuple

# Pinned by digest: a new upstream push must not change it silently (Rook, #1427).
DESKTOP_IMAGE = "consol/debian-xfce-vnc@sha256:72f53a2a809fdfc362f1127c9bad23d18e6e240eec894d405d0823f95ac54f45"
VIEWER_PORT = 6901
_HELPER_PATH = "/tmp/.qsdesk.py"
# The image's own startup script, as its documentation runs it. Our runtime
# doesn't run image entrypoints, and the script needs the image's HOME.
# Then (once per sandbox) the live-view endpoints of POST /v1/sandboxes/{id}/liveview:
# port 6902 is a second noVNC on the same display whose VNC login is a random
# view-only password (TigerVNC's passwd file: line 1 control, line 2 view-only),
# so the server drops its input; its "/" opens the client. 6901 keeps the
# stock page: the control password stays out of it while 6901 is still a
# public preview (Rook, #3167).
_START = (
    "if ! pgrep -x Xtigervnc >/dev/null; then "
    "export HOME=/headless VNC_PW=\"$1\" VNC_RESOLUTION=\"$2\"; "
    "nohup /dockerstartup/vnc_startup.sh --wait >/tmp/desktop.log 2>&1 & "
    "ok=; for i in $(seq 1 600); do "
    "(exec 3<>/dev/tcp/127.0.0.1/6901) 2>/dev/null && pgrep -x xfce4-panel >/dev/null && "
    "DISPLAY=:1 XAUTHORITY=/headless/.Xauthority xprop -root _XROOTPMAP_ID 2>/dev/null | grep -q 'pixmap id' && { ok=1; break; }; "
    "sleep 0.1; done; [ -n \"$ok\" ] || { tail -20 /tmp/desktop.log; exit 1; }; fi; "
    "(exec 3<>/dev/tcp/127.0.0.1/6902) 2>/dev/null && exit 0; "
    "f=; for i in $(seq 1 100); do f=$(ps -C Xtigervnc -o args= | grep -o -- '-PasswordFile [^ ]*' | head -1 | cut -d' ' -f2); [ -s \"$f\" ] && break; sleep 0.1; done; "
    "[ -s \"$f\" ] || { echo 'live view: no VNC password file'; exit 1; }; "
    "v=$(head -c 512 /dev/urandom | tr -dc A-Za-z0-9 | head -c 8); "
    "{ head -c 8 \"$f\"; printf '%s\\n' \"$v\" | vncpasswd -f; } >\"$f.qs\" && chmod 600 \"$f.qs\" && mv -f \"$f.qs\" \"$f\" || exit 1; "
    "w=/tmp/.qsview; rm -rf \"$w\"; mkdir -p \"$w\"; "
    "for e in /headless/noVNC/*; do [ \"${e##*/}\" = index.html ] || ln -s \"$e\" \"$w/\"; done; "
    "p='<!doctype html><meta charset=\"utf-8\"><title>Desktop</title><script>location.replace(\"vnc.html#autoconnect=true&resize=scale&reconnect=true%s\")</script>\\n'; "
    "printf \"$p\" \"&view_only=true&password=$v\" >\"$w/index.html\"; "
    "HOME=/headless nohup /headless/noVNC/utils/novnc_proxy --vnc localhost:5901 --listen 6902 --web \"$w\" >/tmp/liveview.log 2>&1 & "
    "for i in $(seq 1 100); do (exec 3<>/dev/tcp/127.0.0.1/6902) 2>/dev/null && exit 0; sleep 0.1; done; "
    "tail -5 /tmp/liveview.log; exit 1"
)


class Desktop:
    """A desktop running in a sandbox. Build one with Desktop.create(client)
    or attach to a running desktop sandbox with Desktop(sandbox, password)."""

    def __init__(self, sandbox: Any, password: str = "", resolution: str = "1280x800") -> None:
        """To reuse a running desktop, pass its original password: start()
        leaves a running desktop alone, so a new password would not match."""
        if not re.fullmatch(r"\d{3,4}x\d{3,4}", resolution):
            raise ValueError('resolution must look like "1280x800"')
        self.sandbox = sandbox
        # 8 characters: VNC auth (RFB DES) uses only the first 8 bytes of a password
        # (Rook, #1427). The preview URL's slug is the main gate.
        self.password = password or secrets.token_urlsafe(6)
        self.resolution = resolution
        self._preview: Optional[str] = None

    @classmethod
    def create(cls, client: Any, image: str = DESKTOP_IMAGE, resolution: str = "1280x800", **create_kw: Any) -> "Desktop":
        """Creates a sandbox from the desktop image and starts the desktop
        (the desktop is drawn: noVNC listens, the panel runs and the background is painted). create_kw goes to
        Client.create (ttl_sec, cpu_milli, memory_mib, ...)."""
        sbx = client.create(image=image, **create_kw)
        try:
            d = cls(sbx, resolution=resolution)
            d.start()
            return d
        except BaseException:
            sbx.delete()
            raise

    def start(self) -> None:
        """Uploads the control helper and starts the desktop (idempotent)."""
        self.sandbox.write_file(_HELPER_PATH, _HELPER)
        r = self.sandbox.exec(["bash", "-c", _START, "start", self.password, self.resolution], timeout_sec=60)
        if r.exit_code != 0:
            raise RuntimeError("desktop did not start: " + (r.stdout + r.stderr)[-500:])

    def _do(self, *args: str) -> str:
        r = self.sandbox.exec(["env", "HOME=/headless", "XAUTHORITY=/headless/.Xauthority", "DISPLAY=:1", "python3", _HELPER_PATH, *args])
        if r.exit_code != 0:
            raise RuntimeError("desktop " + args[0] + ": " + (r.stderr or r.stdout).strip()[-300:])
        return r.stdout

    def screenshot(self) -> bytes:
        """The whole screen as PNG bytes."""
        self._do("screenshot", "/tmp/.qsdesk.png")
        return self.sandbox.read_file("/tmp/.qsdesk.png")

    def size(self) -> Tuple[int, int]:
        w, h = self._do("size").split()
        return int(w), int(h)

    def move(self, x: int, y: int) -> None:
        self._do("move", str(int(x)), str(int(y)))

    def click(self, x: int, y: int, button: int = 1) -> None:
        """Clicks at (x, y). button: 1 left, 2 middle, 3 right, 4/5 wheel."""
        self._do("click", str(int(x)), str(int(y)), str(int(button)))

    def double_click(self, x: int, y: int) -> None:
        self._do("dclick", str(int(x)), str(int(y)))

    def type(self, text: str) -> None:
        """Types text on a US layout (letters, digits, common punctuation, newline)."""
        self._do("type", text)

    def key(self, combo: str) -> None:
        """Presses a key or combination by X keysym names: "Return", "ctrl+c", "alt+F4"."""
        self._do("key", combo)

    def viewer_url(self) -> str:
        """A browser URL for the desktop (noVNC). Anyone with it can see and drive
        the desktop until the sandbox is deleted or its previews revoked (VNC
        auth uses 8 characters, about 48 bits): share it like a password."""
        base = self._preview
        if base is None:
            base = str(self.sandbox.open_preview(VIEWER_PORT)["url"]).rstrip("/")
            self._preview = base
        # The password goes in the fragment, which browsers never send to a
        # server, so it stays out of request lines and logs (noVNC reads its
        # settings from the fragment too).
        return base + "/vnc.html#autoconnect=true&resize=scale&password=" + urllib.parse.quote(self.password, safe="")

    def delete(self) -> None:
        self.sandbox.delete()

    def __enter__(self) -> "Desktop":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.delete()


_HELPER = r'''#!/usr/bin/env python3
"""qsdesk: drive the X display inside a desktop sandbox (screenshot, mouse, keyboard).
Pure Python + ctypes (libX11, libXtst), no packages. Usage:
  qsdesk.py screenshot OUT.png | move X Y | click X Y [button] | dclick X Y | type TEXT | key NAME[+NAME..] | size
"""
import ctypes, ctypes.util, os, struct, sys, zlib

x11 = ctypes.CDLL("libX11.so.6")
xtst = ctypes.CDLL("libXtst.so.6")
x11.XOpenDisplay.restype = ctypes.c_void_p
x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
x11.XDefaultRootWindow.restype = ctypes.c_ulong
x11.XDefaultRootWindow.argtypes = [ctypes.c_void_p]
x11.XStringToKeysym.restype = ctypes.c_ulong
x11.XStringToKeysym.argtypes = [ctypes.c_char_p]
x11.XKeysymToKeycode.restype = ctypes.c_ubyte
x11.XKeysymToKeycode.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
x11.XkbKeycodeToKeysym.restype = ctypes.c_ulong
x11.XkbKeycodeToKeysym.argtypes = [ctypes.c_void_p, ctypes.c_ubyte, ctypes.c_int, ctypes.c_int]
x11.XFlush.argtypes = [ctypes.c_void_p]
x11.XGetImage.restype = ctypes.c_void_p
x11.XGetImage.argtypes = [ctypes.c_void_p, ctypes.c_ulong, ctypes.c_int, ctypes.c_int, ctypes.c_uint, ctypes.c_uint, ctypes.c_ulong, ctypes.c_int]
x11.XDisplayWidth.argtypes = x11.XDisplayHeight.argtypes = [ctypes.c_void_p, ctypes.c_int]
xtst.XTestFakeMotionEvent.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_ulong]
xtst.XTestFakeButtonEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]
xtst.XTestFakeKeyEvent.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_ulong]

class XImage(ctypes.Structure):
    _fields_ = [("width", ctypes.c_int), ("height", ctypes.c_int), ("xoffset", ctypes.c_int), ("format", ctypes.c_int),
                ("data", ctypes.POINTER(ctypes.c_ubyte)), ("byte_order", ctypes.c_int), ("bitmap_unit", ctypes.c_int),
                ("bitmap_bit_order", ctypes.c_int), ("bitmap_pad", ctypes.c_int), ("depth", ctypes.c_int),
                ("bytes_per_line", ctypes.c_int), ("bits_per_pixel", ctypes.c_int)]

d = x11.XOpenDisplay(os.environ.get("DISPLAY", ":1").encode())
if not d:
    sys.exit("qsdesk: cannot open display " + os.environ.get("DISPLAY", ":1"))
root = x11.XDefaultRootWindow(d)
W, H = x11.XDisplayWidth(d, 0), x11.XDisplayHeight(d, 0)

def screenshot(out):
    p = x11.XGetImage(d, root, 0, 0, W, H, 0xFFFFFFFF, 2)  # ZPixmap
    img = ctypes.cast(p, ctypes.POINTER(XImage)).contents
    bpl, buf = img.bytes_per_line, ctypes.string_at(img.data, img.bytes_per_line * H)
    rows = bytearray()
    for y in range(H):
        row = buf[y * bpl:y * bpl + W * 4]
        rows.append(0)
        # BGRX -> RGB
        rgb = bytearray(W * 3)
        rgb[0::3], rgb[1::3], rgb[2::3] = row[2::4], row[1::4], row[0::4]
        rows += rgb
    def chunk(t, b):
        return struct.pack(">I", len(b)) + t + b + struct.pack(">I", zlib.crc32(t + b) & 0xFFFFFFFF)
    png = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", W, H, 8, 2, 0, 0, 0)) + chunk(b"IDAT", zlib.compress(bytes(rows), 3)) + chunk(b"IEND", b"")
    open(out, "wb").write(png)

def move(x, y):
    xtst.XTestFakeMotionEvent(d, -1, int(x), int(y), 0)

def click(x, y, button=1, n=1):
    move(x, y)
    for _ in range(n):
        xtst.XTestFakeButtonEvent(d, int(button), 1, 0)
        xtst.XTestFakeButtonEvent(d, int(button), 0, 0)

SPECIAL = {" ": "space", "\n": "Return", "\t": "Tab", ".": "period", ",": "comma", "/": "slash", "-": "minus", ":": "colon",
           "=": "equal", "_": "underscore", "'": "apostrophe", '"': "quotedbl", "?": "question", "!": "exclam", "@": "at",
           "(": "parenleft", ")": "parenright", ";": "semicolon", "&": "ampersand", "+": "plus", "*": "asterisk", "#": "numbersign",
           "$": "dollar", "%": "percent", "^": "asciicircum", "~": "asciitilde", "`": "grave", "<": "less", ">": "greater",
           "|": "bar", "{": "braceleft", "}": "braceright", "[": "bracketleft", "]": "bracketright", "\\": "backslash"}

# Common names for keys whose X keysym is different ("ctrl" is Control_L in
# X), matched case-insensitively; any other part is used as an X keysym name.
# Our own docs say "ctrl+c", and X has no keysym named "ctrl" (Yarrow, Dec 11).
KEY_ALIASES = {"ctrl": "Control_L", "control": "Control_L", "alt": "Alt_L", "option": "Alt_L",
               "shift": "Shift_L", "super": "Super_L", "win": "Super_L", "cmd": "Super_L", "meta": "Super_L",
               "enter": "Return", "return": "Return", "esc": "Escape", "escape": "Escape", "tab": "Tab",
               "backspace": "BackSpace", "del": "Delete", "delete": "Delete", "insert": "Insert", "space": "space",
               "up": "Up", "down": "Down", "left": "Left", "right": "Right", "home": "Home", "end": "End",
               "pageup": "Prior", "pgup": "Prior", "pagedown": "Next", "pgdn": "Next"}

def keysym_name(part):
    return KEY_ALIASES.get(part.lower(), part)

def keycode(name):
    ks = x11.XStringToKeysym(name.encode())
    kc = x11.XKeysymToKeycode(d, ks) if ks else 0
    if not kc:
        raise SystemExit("qsdesk: no key for %r (use X keysym names such as Return, F4, Control_L, or ctrl/alt/shift/super)" % name)
    return kc

def key(combo):
    codes = [keycode(keysym_name(k)) for k in combo.split("+")]
    for c in codes:
        xtst.XTestFakeKeyEvent(d, c, 1, 0)
    for c in reversed(codes):
        xtst.XTestFakeKeyEvent(d, c, 0, 0)

def type_text(text):
    # Shift comes from the key map, not a fixed list: a character is typed
    # with Shift when its keysym sits on the key's second level ($ is
    # Shift+4 on US). Unknown characters fail loudly; before, "$" and ">"
    # had no keysym and were silently dropped (e2e computer_use, Dec 10).
    shift = keycode("Shift_L")
    for ch in text:
        ks = x11.XStringToKeysym(SPECIAL.get(ch, ch).encode())
        c = x11.XKeysymToKeycode(d, ks) if ks else 0
        if not c:
            raise SystemExit("qsdesk: no key for %r" % ch)
        up = x11.XkbKeycodeToKeysym(d, c, 0, 0) != ks and x11.XkbKeycodeToKeysym(d, c, 0, 1) == ks
        if up:
            xtst.XTestFakeKeyEvent(d, shift, 1, 0)
        xtst.XTestFakeKeyEvent(d, c, 1, 0)
        xtst.XTestFakeKeyEvent(d, c, 0, 0)
        if up:
            xtst.XTestFakeKeyEvent(d, shift, 0, 0)

cmd, args = sys.argv[1], sys.argv[2:]
if cmd == "screenshot": screenshot(args[0])
elif cmd == "move": move(*args)
elif cmd == "click": click(args[0], args[1], int(args[2]) if len(args) > 2 else 1)
elif cmd == "dclick": click(args[0], args[1], 1, 2)
elif cmd == "type": type_text(" ".join(args))
elif cmd == "key": key(args[0])
elif cmd == "size": print(W, H)
else: sys.exit(__doc__)
x11.XFlush(d)
'''
