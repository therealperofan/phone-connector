#!/usr/bin/env python3
"""
phone_mcp.py — свой MCP-коннектор, чтобы Claude (claude.ai) мог управлять
вашим Android-телефоном: видеть экран, нажимать, листать, печатать,
открывать приложения.

Работает внутри Termux на самом телефоне. Управляет телефоном через
«Отладку по Wi-Fi» (adb к самому себе). Наружу выходит через бесплатный
туннель ngrok с постоянным адресом (запасной вариант — Cloudflare). Только стандартная библиотека Python; Pillow (если
установлен) уменьшает скриншоты.

Команды:
    python phone_mcp.py start            — всё сразу: adb + сервер + туннель, печатает адрес для Claude
    python phone_mcp.py pair PORT CODE   — один раз: спаривание с «Отладкой по Wi-Fi»
    python phone_mcp.py connect          — подключиться к adb (ищет порт сам)
    python phone_mcp.py serve            — только сервер, без туннеля
    python phone_mcp.py new-token        — сменить секретный ключ (старый адрес перестанет работать)
    python phone_mcp.py check            — проверить, что adb видит телефон
    python phone_mcp.py stop             — остановить запущенный коннектор
    python phone_mcp.py update           — скачать свежую версию с GitHub
    python phone_mcp.py setup            — кнопки для Termux:Widget и автозапуск Termux:Boot
    python phone_mcp.py ngrok ТОКЕН ДОМЕН — настроить постоянный адрес ngrok

Без гарантий. Проверено на Galaxy S26 Ultra (Android 16) с Samsung DeX.
"""

import base64
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shlex
import shutil
import signal
import struct
import subprocess
import sys
import threading
import time
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

VERSION = "0.2.0"
HOST = "127.0.0.1"
PORT = int(os.environ.get("PHONE_MCP_PORT", "8765"))
CONF_DIR = os.path.expanduser("~/.phone-mcp")
CONF_PATH = os.path.join(CONF_DIR, "config.json")
FIXED_ADB_PORT = 5555
UPDATE_URL = "https://raw.githubusercontent.com/therealperofan/phone-connector/main/phone_mcp.py"
PID_PATH = os.path.join(CONF_DIR, "phone.pid")
MAX_IMAGE_EDGE = 1280  # длинная сторона скриншота, который видит Claude
PROTOCOL_VERSIONS = ["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"]

# Приложения, к которым Claude не допускается (регулярные выражения по имени пакета).
# Пока такое приложение на экране, все действия и скриншоты блокируются.
DEFAULT_DENYLIST = [
    r"bank", r"swedbank", r"(^|\.)seb(\.|$)", r"citadele", r"luminor", r"revolut",
    r"transferwise", r"paypal", r"wallet", r"spay", r"samsung\.android\.samsungpass",
    r"binance", r"coinbase", r"crypto", r"metamask", r"bybit", r"kraken",
    r"authenticator", r"authy", r"smartid", r"smart_id", r"mobileid", r"eparaksts",
    r"bitwarden", r"1password", r"lastpass", r"keepass", r"dashlane", r"protonpass",
]


# ---------------------------------------------------------------- настройки

def load_config():
    os.makedirs(CONF_DIR, exist_ok=True)
    conf = {}
    if os.path.exists(CONF_PATH):
        with open(CONF_PATH, encoding="utf-8") as f:
            conf = json.load(f)
    changed = False
    if not conf.get("token"):
        conf["token"] = secrets.token_urlsafe(32)
        changed = True
    if "allowed_networks" not in conf:
        # Claude подключается к коннекторам только с адресов Anthropic.
        # Пустой список = пускать с любых адресов (только по ключу).
        conf["allowed_networks"] = ["160.79.104.0/21"]
        changed = True
    if "denylist" not in conf:
        conf["denylist"] = DEFAULT_DENYLIST
        changed = True
    if changed:
        save_config(conf)
    return conf


def save_config(conf):
    os.makedirs(CONF_DIR, exist_ok=True)
    tmp = CONF_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(conf, f, ensure_ascii=False, indent=2)
    os.replace(tmp, CONF_PATH)
    try:
        os.chmod(CONF_PATH, 0o600)
    except OSError:
        pass


CONF = None  # заполняется в main()


def log(*a):
    print(time.strftime("[%H:%M:%S]"), *a, file=sys.stderr, flush=True)


# ---------------------------------------------------------------- adb

class AdbError(Exception):
    pass


ADB_LOCK = threading.Lock()
STATE = {"serial": None, "scale": 1.0, "screen": "auto", "disp": None, "disp_ts": 0}


def _run(args, timeout=20, binary=False):
    try:
        p = subprocess.run(args, capture_output=True, timeout=timeout)
    except FileNotFoundError:
        raise AdbError("adb не найден. Выполните в Termux: pkg install android-tools")
    except subprocess.TimeoutExpired:
        raise AdbError("adb не ответил вовремя: " + " ".join(args[:4]))
    out = p.stdout if binary else p.stdout.decode("utf-8", "replace")
    return p.returncode, out, p.stderr.decode("utf-8", "replace")


def adb_devices():
    _, out, _ = _run(["adb", "devices"], timeout=10)
    devs = []
    for line in out.splitlines()[1:]:
        parts = line.split()
        if len(parts) >= 2:
            devs.append((parts[0], parts[1]))
    return devs


def mdns_connect_port():
    """Порт «Отладки по Wi-Fi», найденный через mDNS (меняется после перезагрузки)."""
    code, out, _ = _run(["adb", "mdns", "services"], timeout=10)
    if code != 0:
        return None
    for line in out.splitlines():
        if "_adb-tls-connect" in line:
            m = re.search(r":(\d+)\s*$", line.strip())
            if m:
                return int(m.group(1))
    return None


def scan_local_ports(lo=30000, hi=50000):
    """Открытые порты на 127.0.0.1 в диапазоне, где Android держит «Отладку по Wi-Fi»."""
    import socket
    found = []
    skip = {PORT, 5037, FIXED_ADB_PORT}
    for port in range(lo, hi):
        if port in skip:
            continue
        sck = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sck.settimeout(0.05)
        try:
            if sck.connect_ex(("127.0.0.1", port)) == 0:
                found.append(port)
        except OSError:
            pass
        finally:
            sck.close()
        if len(found) >= 8:
            break
    return found


def adb_connect(verbose=False):
    """Найти рабочее подключение: localhost:5555, затем порт из mDNS → переключить на 5555."""
    def say(msg):
        if verbose:
            print(msg)

    for serial, state in adb_devices():
        if state == "device":
            STATE["serial"] = serial
            return serial

    _run(["adb", "connect", f"127.0.0.1:{FIXED_ADB_PORT}"], timeout=10)
    for serial, state in adb_devices():
        if state == "device":
            STATE["serial"] = serial
            return serial

    def try_port(port):
        serial = f"127.0.0.1:{port}"
        _run(["adb", "connect", serial], timeout=8)
        if not any(s_ == serial and st == "device" for s_, st in adb_devices()):
            return None
        # Постоянный порт 5555 — работает до перезагрузки телефона
        _run(["adb", "-s", serial, "tcpip", str(FIXED_ADB_PORT)], timeout=10)
        time.sleep(2)
        for _ in range(5):
            _run(["adb", "connect", f"127.0.0.1:{FIXED_ADB_PORT}"], timeout=8)
            for s_, st in adb_devices():
                if st == "device":
                    STATE["serial"] = s_
                    return s_
            time.sleep(1)
        return None

    port = mdns_connect_port()
    if port:
        say(f"Нашёл «Отладку по Wi-Fi» на порту {port}, подключаюсь…")
        r = try_port(port)
        if r:
            return r
    # После перезагрузки порт «Отладки по Wi-Fi» случайный — ищем его сами
    say("Ищу порт «Отладки по Wi-Fi»…")
    for port in scan_local_ports():
        r = try_port(port)
        if r:
            say(f"Нашёл на порту {port}")
            return r
    raise AdbError(
        "Телефон не подключён к adb. Включите «Отладку по Wi-Fi» (Настройки → "
        "Параметры разработчика) и выполните в Termux: python phone_mcp.py connect. "
        "Если не помогает: adb connect 127.0.0.1:ПОРТ (порт видно на экране «Отладка по Wi-Fi»)."
    )


def adb(*args, timeout=20, binary=False, retry=True):
    with ADB_LOCK:
        serial = STATE["serial"] or adb_connect()
        code, out, err = _run(["adb", "-s", serial, *args], timeout=timeout, binary=binary)
        if code != 0 and retry and ("not found" in err or "offline" in err or "no devices" in err):
            STATE["serial"] = None
            serial = adb_connect()
            code, out, err = _run(["adb", "-s", serial, *args], timeout=timeout, binary=binary)
        if code != 0:
            raise AdbError((err or (out if isinstance(out, str) else "")).strip()[:500] or "ошибка adb")
        return out


def shell(cmd, timeout=20):
    return adb("shell", cmd, timeout=timeout)


# ---------------------------------------------------------------- телефон

def foreground_package():
    out = shell("dumpsys window | grep -E 'mCurrentFocus|mFocusedApp'", timeout=10)
    for line in out.splitlines():
        m = re.search(r"\s([a-zA-Z][\w.]+)/[\w.$]+", line)
        if m:
            return m.group(1)
    return ""


def is_denied(pkg):
    if not pkg:
        return False
    for pat in CONF.get("denylist", []):
        try:
            if re.search(pat, pkg, re.IGNORECASE):
                return True
        except re.error:
            if pat.lower() in pkg.lower():
                return True
    return False


class Denied(Exception):
    pass


def guard():
    pkg = foreground_package()
    if is_denied(pkg):
        raise Denied(
            f"Сейчас на экране «{pkg}» — это приложение в списке запрещённых "
            "(банки, платежи, пароли). Claude не видит и не трогает его. "
            "Попросите человека самого выйти из приложения."
        )
    return pkg


PNG_MAGIC = b"\x89PNG\r\n\x1a\n"


def png_size(data):
    if data[:8] != PNG_MAGIC:
        raise AdbError("screencap вернул не PNG: " + data[:120].decode("utf-8", "replace"))
    w, h = struct.unpack(">II", data[16:24])
    return w, h


def list_displays():
    """Экраны Android: встроенный (0) и, например, DeX/HDMI."""
    out = shell("dumpsys display", timeout=15)
    res, seen = [], set()
    for line in out.splitlines():
        if "DisplayInfo{" not in line:
            continue
        m_id = re.search(r"displayId (\d+)", line)
        if not m_id or m_id.group(1) in seen:
            continue
        m_name = re.search(r'DisplayInfo\{"([^"]*)"', line)
        m_real = re.search(r"real (\d+) x (\d+)", line)
        m_uid = re.search(r'uniqueId "([^"]*)"', line)
        m_state = re.search(r"state (ON|OFF|DOZE\w*|VR|UNKNOWN)", line)
        if not m_real:
            continue
        seen.add(m_id.group(1))
        res.append({
            "id": int(m_id.group(1)), "name": m_name.group(1) if m_name else "",
            "w": int(m_real.group(1)), "h": int(m_real.group(2)),
            "uid": m_uid.group(1) if m_uid else "", "state": m_state.group(1) if m_state else "?",
        })
    return res


def target_display(refresh=False):
    """Какой экран смотреть и нажимать: phone (0), dex (внешний) или auto."""
    if not refresh and STATE["disp"] and time.time() - STATE["disp_ts"] < 30:
        return STATE["disp"]
    try:
        ds = list_displays()
    except AdbError:
        ds = []
    phone = next((d for d in ds if d["id"] == 0), {"id": 0, "name": "phone", "w": 0, "h": 0, "uid": "", "state": "?"})
    others = [d for d in ds if d["id"] != 0 and d["w"] > 0 and d["state"] != "OFF"]
    mode = STATE["screen"]
    if mode == "phone" or not others:
        d = phone
    elif mode == "dex":
        d = others[0]
    else:  # auto: если подключён DeX/второй экран — работаем с ним
        d = others[0]
    STATE["disp"], STATE["disp_ts"] = d, time.time()
    return d


def input_cmd(args):
    d = target_display()
    return f"input -d {d['id']} {args}" if d["id"] != 0 else f"input {args}"


def _screencap(d):
    tries = []
    if d["id"] != 0:
        if d["uid"].startswith("local:"):
            tries.append(["exec-out", "screencap", "-d", d["uid"].split(":", 1)[1], "-p"])
        tries.append(["exec-out", "screencap", "-d", str(d["id"]), "-p"])
    tries.append(["exec-out", "screencap", "-p"])
    last = None
    for t in tries:
        try:
            data = adb(*t, binary=True, timeout=25)
        except AdbError as e:
            last = e
            continue
        # При нескольких экранах screencap пишет предупреждение перед картинкой — отрезаем его
        i = data.find(PNG_MAGIC)
        if i >= 0:
            return data[i:]
        last = AdbError("screencap вернул не PNG: " + data[:160].decode("utf-8", "replace"))
    raise last


def take_screenshot():
    d = target_display()
    data = _screencap(d)
    w, h = png_size(data)
    scale = max(w, h) / MAX_IMAGE_EDGE if max(w, h) > MAX_IMAGE_EDGE else 1.0
    dark = False
    try:
        from PIL import Image  # pkg install python-pillow
        img = Image.open(io.BytesIO(data)).convert("RGB")
        dark = max(img.resize((16, 16)).convert("L").getdata()) < 8
        if scale > 1.0:
            img = img.resize((round(w / scale), round(h / scale)), Image.LANCZOS)
        buf = io.BytesIO()
        img.save(buf, "JPEG", quality=70)
        out, mime, sw, sh = buf.getvalue(), "image/jpeg", img.width, img.height
    except ImportError:
        scale = 1.0
        out, mime, sw, sh = data, "image/png", w, h
    STATE["scale"] = scale
    STATE["scale_known"] = True
    STATE["size"] = (w, h)
    return out, mime, sw, sh, w, h, d, dark


def to_device(x, y):
    s = STATE["scale"]
    return int(round(float(x) * s)), int(round(float(y) * s))


def from_device(x, y):
    s = STATE["scale"]
    return int(round(x / s)), int(round(y / s))


def ensure_scale():
    """Если скриншотов ещё не было — посчитать масштаб по размеру экрана."""
    if STATE.get("scale_known"):
        return
    d = target_display()
    w, h = d.get("w") or 0, d.get("h") or 0
    if not w:
        try:
            nums = re.findall(r"(\d+)x(\d+)", shell("wm size", timeout=10))
            if nums:
                w, h = map(int, nums[-1])
        except AdbError:
            pass
    if w:
        try:
            import PIL  # noqa: F401
            m = max(w, h)
            STATE["scale"] = m / MAX_IMAGE_EDGE if m > MAX_IMAGE_EDGE else 1.0
        except ImportError:
            STATE["scale"] = 1.0
        STATE["size"] = (w, h)
    STATE["scale_known"] = True


KEYS = {
    "back": 4, "home": 3, "recents": 187, "enter": 66, "delete": 67, "backspace": 67,
    "tab": 61, "escape": 111, "menu": 82, "search": 84, "volume_up": 24,
    "volume_down": 25, "mute": 164, "power": 26, "wakeup": 224, "sleep": 223,
    "play_pause": 85, "next": 87, "previous": 88, "camera": 27,
    "notifications": None, "quick_settings": None,
}

ADB_IME = "com.android.adbkeyboard/.AdbIME"


def _input_ascii(text):
    # input text не понимает пробелы — их передают как %s; переводы строк — кнопкой Enter
    for i, part in enumerate(text.split("\n")):
        if i:
            shell(input_cmd("keyevent 66"))
        if part:
            shell(input_cmd("text " + shlex.quote(part.replace(" ", "%s"))))


def type_text(text):
    if not text:
        return "Пустой текст"
    if text.isascii():
        _input_ascii(text)
        return "Напечатано"
    # Кириллица, латышские буквы и т.п.
    # 1) клавиатура ADBKeyBoard, если установлена
    pkgs = shell("pm list packages com.android.adbkeyboard", timeout=10)
    if "com.android.adbkeyboard" in pkgs:
        prev = shell("settings get secure default_input_method", timeout=10).strip()
        if prev != ADB_IME:
            shell(f"ime enable {ADB_IME}; ime set {ADB_IME}", timeout=10)
            time.sleep(0.6)
        try:
            b64 = base64.b64encode(text.encode("utf-8")).decode()
            shell(f"am broadcast -a ADB_INPUT_B64 --es msg {b64}", timeout=15)
            time.sleep(0.3)
        finally:
            if prev and prev != ADB_IME and prev != "null":
                shell(f"ime set {shlex.quote(prev)}", timeout=10)
        return "Напечатано (через ADBKeyBoard)"
    # 2) буфер обмена через Termux:API + кнопка «Вставить»
    if shutil.which("termux-clipboard-set"):
        try:
            subprocess.run(["termux-clipboard-set"], input=text.encode("utf-8"), timeout=15, check=True)
        except (subprocess.SubprocessError, OSError) as e:
            raise AdbError(f"Не удалось записать в буфер обмена: {e}")
        time.sleep(0.3)
        shell(input_cmd("keyevent 279"))  # KEYCODE_PASTE
        return "Вставлено через буфер обмена. Проверьте скриншотом, что текст появился."
    raise AdbError(
        "Стандартный ввод adb умеет только латиницу. Для кириллицы и латышских букв "
        "установите приложение Termux:API и выполните pkg install termux-api (см. инструкцию)."
    )


def ui_elements(limit=150):
    shell("uiautomator dump /sdcard/.phone_mcp_ui.xml", timeout=25)
    xml = shell("cat /sdcard/.phone_mcp_ui.xml", timeout=10)
    shell("rm -f /sdcard/.phone_mcp_ui.xml", timeout=10)
    start = xml.find("<?xml")
    if start < 0:
        start = xml.find("<hierarchy")
    root = ET.fromstring(xml[start:].strip())
    ensure_scale()
    items = []
    for node in root.iter("node"):
        text = (node.get("text") or "").strip()
        desc = (node.get("content-desc") or "").strip()
        rid = (node.get("resource-id") or "").split("/")[-1]
        clickable = node.get("clickable") == "true"
        editable = node.get("class", "").endswith("EditText")
        if not (text or desc or ((clickable or editable) and rid)):
            continue
        m = re.findall(r"\d+", node.get("bounds", ""))
        if len(m) != 4:
            continue
        x1, y1, x2, y2 = map(int, m)
        if x2 <= x1 or y2 <= y1:
            continue
        cx, cy = from_device((x1 + x2) / 2, (y1 + y2) / 2)
        label = text or desc or rid
        flags = []
        if clickable:
            flags.append("кнопка")
        if editable:
            flags.append("поле ввода")
        if node.get("checked") == "true":
            flags.append("отмечено")
        if node.get("scrollable") == "true":
            flags.append("прокрутка")
        items.append(f"({cx},{cy}) {label[:120]}" + (f" [{', '.join(flags)}]" if flags else ""))
        if len(items) >= limit:
            break
    return items


def list_apps(query=""):
    out = shell("pm list packages -3", timeout=20)
    pkgs = sorted(l.split(":", 1)[1].strip() for l in out.splitlines() if l.startswith("package:"))
    # Популярные системные приложения тоже полезны
    sysout = shell("pm list packages -s", timeout=20)
    useful = ("camera", "gallery", "contacts", "dialer", "messaging", "calendar", "clock",
              "settings", "chrome", "gm", "youtube", "maps", "myfiles", "photos", "calculator", "notes")
    for l in sysout.splitlines():
        if l.startswith("package:"):
            p = l.split(":", 1)[1].strip()
            if any(u in p.split(".")[-1] or p.endswith("." + u) for u in useful):
                pkgs.append(p)
    pkgs = sorted(set(p for p in pkgs if not is_denied(p)))
    if query:
        q = query.lower()
        pkgs = [p for p in pkgs if q in p.lower()]
    return pkgs


def open_app(name):
    name = name.strip()
    pkg = name
    if not re.fullmatch(r"[a-zA-Z][\w]*(\.[\w]+)+", name):
        matches = list_apps(name)
        if not matches:
            raise AdbError(f"Не нашёл приложение по запросу «{name}». Вызовите list_apps.")
        pkg = matches[0]
    if is_denied(pkg):
        raise Denied(f"«{pkg}» в списке запрещённых приложений, открывать его нельзя.")
    out = shell(f"monkey -p {shlex.quote(pkg)} -c android.intent.category.LAUNCHER 1", timeout=20)
    if "No activities found" in out or "monkey aborted" in out:
        raise AdbError(f"Не удалось запустить {pkg}")
    return pkg


# ---------------------------------------------------------------- инструменты MCP

def T(name, desc, props=None, required=None, readonly=False):
    return {
        "name": name,
        "description": desc,
        "inputSchema": {"type": "object", "properties": props or {}, "required": required or []},
        "annotations": {"readOnlyHint": readonly, "destructiveHint": False, "openWorldHint": True},
    }


NUM = {"type": "number"}
TOOLS = [
    T("screenshot", "Скриншот экрана. Координаты для tap/swipe берите с этой картинки "
      "(левый верхний угол = 0,0). Делайте новый скриншот после каждого действия. "
      "screen: auto (по умолчанию: экран DeX, если подключён, иначе телефон), phone, dex — выбор запоминается "
      "и для нажатий.",
      {"screen": {"type": "string", "enum": ["auto", "phone", "dex"]}}, readonly=True),
    T("screens", "Список экранов (телефон, DeX/монитор) и какой сейчас выбран.", readonly=True),
    T("ui_elements", "Список видимых элементов экрана (текст, кнопки, поля) с координатами центров. "
      "Дешевле и точнее скриншота, когда нужно найти, куда нажать.", readonly=True),
    T("tap", "Нажать на точку экрана (координаты со скриншота).", {"x": NUM, "y": NUM}, ["x", "y"]),
    T("long_press", "Долгое нажатие.", {"x": NUM, "y": NUM, "ms": {"type": "integer", "default": 800}}, ["x", "y"]),
    T("swipe", "Провести пальцем от (x1,y1) до (x2,y2).",
      {"x1": NUM, "y1": NUM, "x2": NUM, "y2": NUM, "ms": {"type": "integer", "default": 300}},
      ["x1", "y1", "x2", "y2"]),
    T("drag", "Перетащить: зажать в (x1,y1), подержать hold_ms, провести до (x2,y2) и отпустить. "
      "Для виджетов, значков, окон и папок (обычный swipe не удерживает палец).",
      {"x1": NUM, "y1": NUM, "x2": NUM, "y2": NUM,
       "hold_ms": {"type": "integer", "default": 1000}, "steps": {"type": "integer", "default": 10}},
      ["x1", "y1", "x2", "y2"]),
    T("scroll", "Прокрутить экран: up (показать то, что выше), down (что ниже), left, right.",
      {"direction": {"type": "string", "enum": ["up", "down", "left", "right"]}}, ["direction"]),
    T("type_text", "Напечатать текст в активное поле ввода (сначала нажмите на поле). "
      "Любой язык; кириллица вставляется через буфер обмена (нужен Termux:API).",
      {"text": {"type": "string"}}, ["text"]),
    T("press_key", "Нажать системную кнопку.",
      {"key": {"type": "string", "enum": [k for k in KEYS]}}, ["key"]),
    T("open_app", "Открыть приложение по имени пакета (com.whatsapp) или части имени (whatsapp).",
      {"name": {"type": "string"}}, ["name"]),
    T("list_apps", "Список установленных приложений (имена пакетов). Можно отфильтровать.",
      {"query": {"type": "string"}}, readonly=True),
    T("open_url", "Открыть ссылку (https://, tel:, mailto:, geo:) в подходящем приложении.",
      {"url": {"type": "string"}}, ["url"]),
    T("current_app", "Какое приложение сейчас на экране.", readonly=True),
    T("wait", "Подождать N секунд (до 10), например пока загрузится страница.",
      {"seconds": {"type": "number"}}, ["seconds"], readonly=True),
]


def text_result(s, is_error=False):
    return {"content": [{"type": "text", "text": s}], "isError": is_error}


def call_tool(name, a):
    a = a or {}
    if name == "wait":
        time.sleep(max(0.0, min(float(a.get("seconds", 1)), 10.0)))
        return text_result("Готово")
    if name == "list_apps":
        apps = list_apps(a.get("query", ""))
        return text_result("\n".join(apps) if apps else "Ничего не найдено")
    if name == "current_app":
        pkg = foreground_package()
        return text_result(pkg or "неизвестно")
    if name == "open_app":
        pkg = open_app(a["name"])
        time.sleep(1.0)
        return text_result(f"Открыто: {pkg}")
    if name == "open_url":
        url = a["url"].strip()
        if not re.match(r"^(https?|tel|mailto|geo|sms|market):", url, re.I):
            return text_result("Разрешены только ссылки https/http/tel/mailto/geo/sms/market", True)
        shell("am start -a android.intent.action.VIEW -d " + shlex.quote(url), timeout=15)
        time.sleep(1.0)
        guard()
        return text_result("Открыто")
    if name == "press_key" and a.get("key") in ("notifications", "quick_settings"):
        shell("cmd statusbar expand-" + ("notifications" if a["key"] == "notifications" else "settings"))
        return text_result("Готово")

    # Всё остальное — только если на экране не запрещённое приложение
    guard()
    if name == "screenshot":
        if a.get("screen") in ("auto", "phone", "dex") and a["screen"] != STATE["screen"]:
            STATE["screen"] = a["screen"]
            STATE["disp"] = None
            STATE["scale_known"] = False
        img, mime, sw, sh, w, h, d, dark = take_screenshot()
        note = f"Скриншот {sw}x{sh} экрана «{d['name'] or d['id']}» ({w}x{h}). Используйте координаты этой картинки."
        if dark:
            note += " Картинка чёрная: экран выключен или показывает защищённое содержимое. Попробуйте screen=dex или phone."
        return {"content": [
            {"type": "image", "data": base64.b64encode(img).decode(), "mimeType": mime},
            {"type": "text", "text": note},
        ], "isError": False}
    if name == "screens":
        cur = target_display(refresh=True)
        lines = [f"{'→ ' if d['id'] == cur['id'] else '  '}{d['id']}: {d['name']} {d['w']}x{d['h']} {d['state']}"
                 for d in list_displays()]
        return text_result("\n".join(lines) + f"\nРежим: {STATE['screen']}")
    if name == "ui_elements":
        items = ui_elements()
        return text_result("\n".join(items) if items else "Элементов не найдено (попробуйте screenshot)")
    ensure_scale()
    if name == "tap":
        x, y = to_device(a["x"], a["y"])
        shell(input_cmd(f"tap {x} {y}"))
    elif name == "long_press":
        x, y = to_device(a["x"], a["y"])
        ms = int(a.get("ms", 800))
        shell(input_cmd(f"swipe {x} {y} {x} {y} {ms}"))
    elif name == "swipe":
        x1, y1 = to_device(a["x1"], a["y1"])
        x2, y2 = to_device(a["x2"], a["y2"])
        shell(input_cmd(f"swipe {x1} {y1} {x2} {y2} {int(a.get('ms', 300))}"))
    elif name == "drag":
        x1, y1 = to_device(a["x1"], a["y1"])
        x2, y2 = to_device(a["x2"], a["y2"])
        hold = max(0, int(a.get("hold_ms", 1000))) / 1000
        steps = max(2, min(int(a.get("steps", 10)), 40))
        parts = [input_cmd(f"motionevent DOWN {x1} {y1}"), f"sleep {hold:.2f}"]
        for i in range(1, steps + 1):
            xi = round(x1 + (x2 - x1) * i / steps)
            yi = round(y1 + (y2 - y1) * i / steps)
            parts.append(input_cmd(f"motionevent MOVE {xi} {yi}"))
        parts += ["sleep 0.3", input_cmd(f"motionevent UP {x2} {y2}")]
        shell("; ".join(parts), timeout=60)
    elif name == "scroll":
        w, h = STATE.get("size") or (0, 0)
        if not w:
            w, h = map(int, re.findall(r"(\d+)x(\d+)", shell("wm size", timeout=10))[-1])
        cx, cy = w // 2, h // 2
        d = {"down": (cx, int(h * .7), cx, int(h * .3)), "up": (cx, int(h * .3), cx, int(h * .7)),
             "right": (int(w * .8), cy, int(w * .2), cy), "left": (int(w * .2), cy, int(w * .8), cy)}
        x1, y1, x2, y2 = d[a["direction"]]
        shell(input_cmd(f"swipe {x1} {y1} {x2} {y2} 350"))
    elif name == "type_text":
        return text_result(type_text(a["text"]))
    elif name == "press_key":
        code = KEYS.get(a["key"])
        if code is None:
            return text_result("Неизвестная кнопка", True)
        shell(input_cmd(f"keyevent {code}"))
    else:
        return text_result(f"Неизвестный инструмент {name}", True)
    time.sleep(0.4)
    return text_result("Готово. Сделайте screenshot, чтобы увидеть результат.")


# ---------------------------------------------------------------- MCP по HTTP

def rpc_result(id_, result):
    return {"jsonrpc": "2.0", "id": id_, "result": result}


def rpc_error(id_, code, msg):
    return {"jsonrpc": "2.0", "id": id_, "error": {"code": code, "message": msg}}


def handle_rpc(msg):
    if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
        return rpc_error(None, -32600, "Invalid Request")
    method = msg.get("method")
    id_ = msg.get("id")
    is_notification = "id" not in msg
    params = msg.get("params") or {}
    if method is None:  # ответ клиента на наш запрос — нам не нужен
        return None
    if is_notification:
        return None
    if method == "initialize":
        asked = params.get("protocolVersion")
        ver = asked if asked in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[0]
        return rpc_result(id_, {
            "protocolVersion": ver,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "phone", "title": "Мой телефон", "version": VERSION},
            "instructions": (
                "Инструменты управляют настоящим Android-телефоном владельца. "
                "Начинайте со screenshot или ui_elements, после каждого действия проверяйте результат. "
                "Не отправляйте сообщения, письма, не совершайте покупок и не удаляйте ничего "
                "без явного подтверждения владельца в чате. Банковские и платёжные приложения заблокированы."
            ),
        })
    if method == "ping":
        return rpc_result(id_, {})
    if method == "tools/list":
        return rpc_result(id_, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        args = params.get("arguments") or {}
        log("tool:", name, json.dumps(args, ensure_ascii=False)[:200] if name != "type_text" else "(текст скрыт)")
        try:
            return rpc_result(id_, call_tool(name, args))
        except Denied as e:
            return rpc_result(id_, text_result(str(e), True))
        except (AdbError, KeyError, ValueError, ET.ParseError) as e:
            return rpc_result(id_, text_result(f"Ошибка: {e}", True))
    if method in ("resources/list", "prompts/list"):
        return rpc_result(id_, {method.split("/")[0]: []})
    return rpc_error(id_, -32601, f"Method not found: {method}")


class Handler(BaseHTTPRequestHandler):
    server_version = "phone-mcp/" + VERSION
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass

    def log_request(self, code="-", size="-"):
        # Журнал запросов; секретный ключ в адресе скрываем
        path = (getattr(self, "path", "") or "").split("?", 1)[0].replace(CONF["token"], "<ключ>")
        h = getattr(self, "headers", None)
        ip = (h.get("CF-Connecting-IP") or h.get("X-Forwarded-For") or "локально") if h else "?"
        log(f"{self.command} {path[:80]} → {code}  ({ip})")

    def _send(self, code, body=b"", ctype="application/json", extra=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        if body:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if body and self.command != "HEAD":
            self.wfile.write(body)

    def _ip_allowed(self):
        nets = CONF.get("allowed_networks") or []
        ip = self.headers.get("CF-Connecting-IP")
        if ip is None and self.headers.get("X-Forwarded-For"):
            ip = self.headers["X-Forwarded-For"].split(",")[0]
        if not nets or ip is None:
            return True  # локальный запрос в обход туннеля (сервер слушает только 127.0.0.1)
        try:
            addr = ipaddress.ip_address(ip.strip())
            return any(addr in ipaddress.ip_network(n, strict=False) for n in nets)
        except ValueError:
            return False

    def _authorized(self):
        """Ключ принимается в заголовке Authorization: Bearer или в пути /<ключ>/mcp."""
        if not self._ip_allowed():
            log("отклонён запрос с чужого адреса", self.headers.get("CF-Connecting-IP") or self.headers.get("X-Forwarded-For"))
            return False
        token = CONF["token"]
        path = self.path.split("?", 1)[0].rstrip("/")
        auth = self.headers.get("Authorization", "")
        if auth.lower().startswith("bearer ") and hmac.compare_digest(auth[7:].strip(), token):
            return path in ("/mcp", f"/{token}/mcp", "")
        if path == f"/{token}/mcp" or path == f"/{token}":
            return True
        return False

    def _deny(self):
        # 404, а не 401: иначе Claude решает, что нужен вход через OAuth
        time.sleep(0.5)  # замедляем перебор
        self._send(404, {"error": "not found"})

    def do_HEAD(self):
        if not self._authorized():
            return self._deny()
        self._send(405, b"", extra={"Allow": "POST"})

    def do_OPTIONS(self):
        self._send(204, b"", extra={"Allow": "POST, GET, DELETE, OPTIONS"})

    def do_GET(self):
        if self.path.split("?")[0] == "/health":
            return self._send(200, {"ok": True})
        if not self._authorized():
            return self._deny()
        # Поток событий сервер не предлагает
        self._send(405, b"", extra={"Allow": "POST"})

    def do_DELETE(self):
        if not self._authorized():
            return self._deny()
        self._send(405, b"", extra={"Allow": "POST"})

    def do_POST(self):
        if not self._authorized():
            return self._deny()
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 1_000_000:
                return self._send(413, rpc_error(None, -32600, "too large"))
            raw = self.rfile.read(length)
            msg = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return self._send(400, rpc_error(None, -32700, "Parse error"))
        if isinstance(msg, list):
            replies = [r for r in (handle_rpc(m) for m in msg) if r is not None]
            return self._send(200, replies) if replies else self._send(202)
        if isinstance(msg, dict) and msg.get("method") not in (None, "tools/call"):
            log("  mcp:", msg.get("method"))
        reply = handle_rpc(msg)
        if reply is None:
            return self._send(202)
        self._send(200, reply)


def serve(block=True):
    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    t = threading.Thread(target=httpd.serve_forever, daemon=True)
    t.start()
    log(f"Сервер запущен на http://{HOST}:{PORT}")
    if block:
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            pass
    return httpd


# ---------------------------------------------------------------- туннель и запуск

def _url_works(url, tries, pause=5):
    import urllib.request
    for i in range(tries):
        try:
            req = urllib.request.Request(f"{url}/health", headers={"ngrok-skip-browser-warning": "1"})
            with urllib.request.urlopen(req, timeout=8) as r:
                if r.status == 200:
                    return True
        except Exception:
            pass
        if i < tries - 1:
            time.sleep(pause)
    return False


def _spawn(args, url_re, ready_marker, name):
    """Запустить программу туннеля и дождаться её адреса."""
    proc = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True, bufsize=1)
    box = {}

    def reader():
        for line in proc.stdout:
            m = re.search(url_re, line)
            if m and "url" not in box:
                box["url"] = m.group(0)
            if ready_marker is None or ready_marker in line:
                box["ready"] = True
            if os.environ.get("PHONE_MCP_DEBUG"):
                sys.stderr.write(f"[{name}] " + line)

    threading.Thread(target=reader, daemon=True).start()
    for _ in range(120):
        if "url" in box and box.get("ready"):
            return proc, box["url"]
        if proc.poll() is not None:
            break
        time.sleep(0.5)
    proc.terminate()
    return None, None


def tunnel_cloudflare():
    exe = shutil.which("cloudflared")
    if not exe:
        print("    cloudflared не найден (pkg install cloudflared)")
        return None, None
    return _spawn([exe, "tunnel", "--no-autoupdate", "--protocol", "http2", "--url", f"http://{HOST}:{PORT}"],
                  r"https://[a-z0-9-]+\.trycloudflare\.com", "Registered tunnel connection", "cloudflared")


def tunnel_lhr():
    exe = shutil.which("ssh")
    if not exe:
        print("    ssh не найден. Выполните: pkg install openssh")
        return None, None
    return _spawn([exe, "-o", "StrictHostKeyChecking=accept-new", "-o", "ServerAliveInterval=30",
                   "-o", "ExitOnForwardFailure=yes", "-R", f"80:{HOST}:{PORT}", "nokey@localhost.run"],
                  r"https://[a-z0-9-]+\.lhr\.life", None, "localhost.run")


def _ngrok_exe():
    for c in (shutil.which("ngrok"), os.path.expanduser("~/bin/ngrok")):
        if c and os.path.exists(c):
            return c
    return None


def tunnel_ngrok():
    exe = _ngrok_exe()
    tok = CONF.get("ngrok_authtoken")
    if not exe or not tok:
        print("    ngrok не настроен (см. инструкцию: python phone_mcp.py ngrok ТОКЕН ДОМЕН)")
        return None, None
    args = [exe, "http", f"{HOST}:{PORT}", "--authtoken", tok, "--log", "stdout", "--log-format", "logfmt"]
    if CONF.get("ngrok_domain"):
        args += ["--url", "https://" + CONF["ngrok_domain"]]
    # Программа ngrok не видит DNS Android без /etc/resolv.conf — запускаем через termux-chroot
    if shutil.which("termux-chroot"):
        args = ["termux-chroot"] + args
    return _spawn(args, r"https://[a-z0-9.-]+\.ngrok[a-z0-9.-]*\.(app|dev|io)", "started tunnel", "ngrok")


def start_tunnel():
    """PHONE_MCP_TUNNEL=ngrok | cloudflare | lhr | auto.
    auto: ngrok (если настроен) → Cloudflare → localhost.run."""
    mode = os.environ.get("PHONE_MCP_TUNNEL", "auto").lower()
    auto = ([("ngrok", tunnel_ngrok)] if CONF.get("ngrok_authtoken") else []) + \
        [("Cloudflare", tunnel_cloudflare), ("localhost.run", tunnel_lhr)]
    order = {"ngrok": [("ngrok", tunnel_ngrok)],
             "cloudflare": [("Cloudflare", tunnel_cloudflare)],
             "lhr": [("localhost.run", tunnel_lhr)]}.get(mode, auto)
    for name, fn in order:
        print(f"    Пробую туннель {name}…")
        proc, url = fn()
        if not proc:
            print(f"    {name}: не поднялся")
            continue
        print(f"    {name}: соединён, проверяю, что адрес открывается снаружи (до 2 минут)…")
        if _url_works(url, tries=24):
            return proc, url
        print(f"    {name}: адрес так и не открылся")
        if len(order) == 1:
            print("    Отдаю адрес как есть: возможно, он заработает через несколько минут.")
            return proc, url
        proc.terminate()
    raise SystemExit("Ни один туннель не заработал. Проверьте интернет и запустите снова. "
                     "Подробности: PHONE_MCP_DEBUG=1 phone")


def _pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except (OSError, ValueError):
        return False


def running_pid():
    try:
        pid = int(open(PID_PATH).read().strip())
    except (OSError, ValueError):
        return None
    return pid if pid != os.getpid() and _pid_alive(pid) else None


def cmd_stop():
    pid = running_pid()
    if not pid:
        print("Коннектор не запущен.")
        return
    os.kill(pid, signal.SIGTERM)
    for _ in range(20):
        if not _pid_alive(pid):
            break
        time.sleep(0.25)
    print("Коннектор остановлен.")


def cmd_start():
    pid = running_pid()
    if pid:
        print(f"Коннектор уже работает (процесс {pid}). Остановить: python ~/phone_mcp.py stop")
        try:
            print("Адрес:", open(os.path.join(CONF_DIR, "last_url.txt")).read().strip())
        except OSError:
            pass
        return
    os.makedirs(CONF_DIR, exist_ok=True)
    with open(PID_PATH, "w") as f:
        f.write(str(os.getpid()))

    print(f"Коннектор «Мой телефон» {VERSION}")
    print("1/3 Подключаюсь к телефону через adb…")
    try:
        serial = adb_connect(verbose=True)
        print("    OK:", serial)
    except AdbError as e:
        print("    ⚠", e)
        print("    Сервер всё равно запустится и будет переподключаться сам при каждом запросе.")
    if shutil.which("termux-wake-lock"):
        subprocess.run(["termux-wake-lock"], capture_output=True)
    print("2/3 Запускаю сервер…")
    serve(block=False)

    state = {"proc": None}

    def stop(*_):
        if state["proc"]:
            state["proc"].terminate()
        if shutil.which("termux-wake-unlock"):
            subprocess.run(["termux-wake-unlock"], capture_output=True)
        try:
            if running_pid() is None:
                os.remove(PID_PATH)
        except OSError:
            pass
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)

    def open_tunnel():
        delay = 15
        while True:
            try:
                return start_tunnel()
            except SystemExit as e:
                print("    ⚠", e)
                print(f"    Повторю через {delay} секунд (нет интернета?)…")
                time.sleep(delay)
                delay = min(delay * 2, 300)

    print("3/3 Открываю защищённый туннель (до 3 минут)…")
    proc, url = open_tunnel()
    state["proc"] = proc
    full = f"{url}/{CONF['token']}/mcp"
    print("\n" + "=" * 60)
    print("ГОТОВО. Адрес коннектора для Claude (держите в секрете!):\n")
    print(full)
    if "ngrok" in url and CONF.get("ngrok_domain"):
        print("\nАдрес постоянный: в Claude ничего менять не нужно.")
    else:
        print("\nВставьте его в claude.ai → Настройки → Коннекторы → Добавить свой коннектор.")
        print("Адрес меняется при каждом запуске — старый коннектор удалите и добавьте новый.")
    print("Остановить: Ctrl+C или python ~/phone_mcp.py stop")
    print("=" * 60 + "\n")
    try:
        with open(os.path.join(CONF_DIR, "last_url.txt"), "w") as f:
            f.write(full + "\n")
    except OSError:
        pass

    while True:
        if proc.poll() is not None:
            log("Туннель оборвался, поднимаю заново…")
            proc, url2 = open_tunnel()
            state["proc"] = proc
            if url2 != url:
                full = f"{url2}/{CONF['token']}/mcp"
                url = url2
                log("Новый адрес:", full)
                try:
                    with open(os.path.join(CONF_DIR, "last_url.txt"), "w") as f:
                        f.write(full + "\n")
                except OSError:
                    pass
            else:
                log("Туннель снова работает.")
        time.sleep(3)


SHORTCUT_START = """#!/data/data/com.termux/files/usr/bin/bash
# Кнопка Termux:Widget — запустить коннектор
python ~/phone_mcp.py start
echo; read -p "Нажмите Enter, чтобы закрыть окно…"
"""
SHORTCUT_STOP = """#!/data/data/com.termux/files/usr/bin/bash
python ~/phone_mcp.py stop
sleep 2
"""
BOOT_SCRIPT = """#!/data/data/com.termux/files/usr/bin/bash
# Termux:Boot — запуск коннектора после включения телефона
termux-wake-lock
sleep 30   # даём телефону подключиться к Wi-Fi
mkdir -p ~/.phone-mcp
python ~/phone_mcp.py start >> ~/.phone-mcp/boot.log 2>&1
"""


def cmd_setup():
    home = os.path.expanduser("~")
    made = []
    for d, name, body in ((".shortcuts", "Телефон старт", SHORTCUT_START),
                          (".shortcuts", "Телефон стоп", SHORTCUT_STOP),
                          (".termux/boot", "phone-connector", BOOT_SCRIPT)):
        path = os.path.join(home, d, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as f:
            f.write(body)
        os.chmod(path, 0o700)
        made.append(path.replace(home, "~"))
    rc = os.path.join(home, ".bashrc")
    try:
        txt = open(rc).read()
    except OSError:
        txt = ""
    if "alias phone=" not in txt:
        with open(rc, "a") as f:
            f.write("\nalias phone='python ~/phone_mcp.py start'\n")
        made.append("~/.bashrc (команда phone)")
    print("Создано:")
    for m in made:
        print("  ", m)
    print("Кнопки: добавьте на главный экран виджет Termux:Widget.")
    print("Автозапуск: установите Termux:Boot и один раз откройте его.")


def cmd_update():
    import urllib.request
    url = CONF.get("update_url") or UPDATE_URL
    print("Скачиваю", url)
    try:
        req = urllib.request.Request(url, headers={"Cache-Control": "no-cache"})
        with urllib.request.urlopen(req, timeout=30) as r:
            code = r.read()
    except Exception as e:
        raise SystemExit(f"Не удалось скачать обновление: {e}")
    try:
        compile(code, "phone_mcp.py", "exec")
    except SyntaxError as e:
        raise SystemExit(f"Скачанный файл повреждён, обновление отменено: {e}")
    m = re.search(rb'VERSION = "([^"]+)"', code)
    new = m.group(1).decode() if m else "?"
    me = os.path.abspath(__file__)
    tmp = me + ".new"
    with open(tmp, "wb") as f:
        f.write(code)
    os.replace(tmp, me)
    print(f"Обновлено: {VERSION} → {new}")
    if running_pid():
        print("Коннектор сейчас запущен — перезапустите его: python ~/phone_mcp.py stop, затем phone")


def main():
    global CONF
    CONF = load_config()
    cmd = sys.argv[1] if len(sys.argv) > 1 else "start"
    if cmd == "start":
        cmd_start()
    elif cmd == "stop":
        cmd_stop()
    elif cmd == "restart":
        cmd_stop()
        time.sleep(1)
        cmd_start()
    elif cmd == "update":
        cmd_update()
    elif cmd == "setup":
        cmd_setup()
    elif cmd == "version":
        print(VERSION)
    elif cmd == "serve":
        serve()
    elif cmd == "pair":
        if len(sys.argv) != 4:
            raise SystemExit("Использование: python phone_mcp.py pair ПОРТ КОД")
        code, out, err = _run(["adb", "pair", f"127.0.0.1:{sys.argv[2]}", sys.argv[3]], timeout=30)
        print(out or err)
        if code == 0 and "Successfully" in (out + err):
            print("Спаривание прошло. Теперь: python phone_mcp.py connect")
    elif cmd == "connect":
        try:
            print("Подключено:", adb_connect(verbose=True))
        except AdbError as e:
            raise SystemExit(str(e))
    elif cmd == "check":
        try:
            adb_connect()
            print("adb OK:", STATE["serial"])
            print("На экране:", foreground_package())
            print("Размер экрана:", shell("wm size").strip())
        except AdbError as e:
            raise SystemExit(str(e))
    elif cmd == "new-token":
        CONF["token"] = secrets.token_urlsafe(32)
        save_config(CONF)
        print("Новый ключ создан. Перезапустите коннектор и добавьте новый адрес в Claude.")
    elif cmd == "ngrok":
        if len(sys.argv) < 3:
            raise SystemExit("Использование: python phone_mcp.py ngrok ТОКЕН [ДОМЕН.ngrok-free.app]")
        tok = sys.argv[2].strip()
        if not re.fullmatch(r"[A-Za-z0-9_\-]{20,}", tok):
            raise SystemExit("Это не похоже на токен ngrok (в нём только буквы, цифры, _ и -). Скопируйте Authtoken ещё раз.")
        CONF["ngrok_authtoken"] = tok
        if len(sys.argv) > 3:
            CONF["ngrok_domain"] = re.sub(r"^https?://", "", sys.argv[3].strip()).rstrip("/")
        save_config(CONF)
        print("ngrok сохранён." + (f" Постоянный адрес: https://{CONF['ngrok_domain']}" if CONF.get("ngrok_domain") else ""))
        print("Запускайте: phone")
    elif cmd == "token":
        print(CONF["token"])
    else:
        print(__doc__)


if __name__ == "__main__":
    main()
