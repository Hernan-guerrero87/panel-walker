#!/bin/bash
# Instalador de Tienda Walker en tu servidor. Se puede correr varias veces (actualiza sin borrar datos).
set -e
echo "== Instalando Tienda Walker =="
mkdir -p /opt/tienda/data

cat > /opt/tienda/server.py <<'TIENDA_FIN_ARCHIVO'
#!/usr/bin/env python3
"""Tienda Walker - servidor propio (reemplaza a Supabase).

Solo usa Python 3 estándar: no hay que instalar nada.
Datos en /opt/tienda/data (base de datos, APK y logos).

Uso:
  python3 server.py                 -> inicia el servidor (lo hace el servicio "tienda")
  python3 server.py crear-admin     -> crea o cambia un administrador
"""
import base64, hashlib, hmac, json, os, re, secrets, shutil, sqlite3, sys, threading, time, uuid
import urllib.parse
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

BASE_DIR = os.environ.get("TIENDA_DIR", "/opt/tienda")
DATA = os.path.join(BASE_DIR, "data")
FILES = os.path.join(DATA, "files")
DB_PATH = os.path.join(DATA, "tienda.db")
PUBLIC_URL = os.environ.get("TIENDA_URL", "https://walker-tienda.supertools.cl").rstrip("/")
PORT = int(os.environ.get("TIENDA_PORT", "5400"))
BUCKETS = ("apks", "icons")
SESSION_DAYS = 180
DOWNLOAD_HOURS = 6

os.makedirs(FILES, exist_ok=True)
for b in BUCKETS:
    os.makedirs(os.path.join(FILES, b), exist_ok=True)

_key_file = os.path.join(DATA, "secret.key")
if not os.path.exists(_key_file):
    with open(_key_file, "w") as f:
        f.write(secrets.token_hex(32))
    os.chmod(_key_file, 0o600)
SECRET = open(_key_file).read().strip().encode()

# ------------------------------------------------------------------ base de datos
SCHEMA = """
create table if not exists users(
  id text primary key, email text unique not null, pass text not null,
  display_name text, client_number text unique, expires_at text,
  is_admin integer not null default 0, created_at text not null);
create table if not exists sessions(
  token_hash text primary key, user_id text not null, created_at text, last_seen real);
create table if not exists apps(
  id text primary key, package_name text unique not null, name text not null,
  description text, icon_url text, is_public integer not null default 0, created_at text not null);
create table if not exists releases(
  id text primary key, app_id text not null, version_code integer not null, version_name text not null,
  apk_path text, apk_url text, size_bytes integer, changelog text, created_at text not null,
  unique(app_id, version_code));
create table if not exists app_access(
  user_id text not null, app_id text not null, primary key(user_id, app_id));
create table if not exists downloads(
  app_id text, release_id text, user_id text, at text not null);
create index if not exists downloads_at on downloads(at);
"""
_local = threading.local()


def db():
    c = getattr(_local, "db", None)
    if c is None:
        c = sqlite3.connect(DB_PATH, timeout=30)
        c.row_factory = sqlite3.Row
        c.execute("pragma journal_mode=wal")
        c.execute("pragma foreign_keys=on")
        _local.db = c
    return c


def init_db():
    c = db()
    c.executescript(SCHEMA)
    try:
        c.execute("alter table users add column phone text")  # bases antiguas
    except sqlite3.OperationalError:
        pass
    c.commit()


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def norm_ts(v):
    """Acepta fechas ISO (con Z, milisegundos o zona) y las guarda en UTC."""
    if v in (None, ""):
        return None
    s = str(v).strip().replace("Z", "+00:00")
    try:
        d = datetime.fromisoformat(s)
    except ValueError:
        d = datetime.fromisoformat(s[:19])
    if d.tzinfo is None:
        d = d.replace(tzinfo=timezone.utc)
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S+00:00")


def is_expired(user):
    e = user["expires_at"]
    return bool(e) and norm_ts(e) <= now_iso()


# ------------------------------------------------------------------ contraseñas
def hash_pw(pw):
    salt = secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2 ** 14, r=8, p=1, dklen=32)
    return "scrypt$%s$%s" % (base64.b64encode(salt).decode(), base64.b64encode(h).decode())


def check_pw(pw, stored):
    """Devuelve (ok, necesita_rehash). Acepta las contraseñas traídas desde Supabase (bcrypt)."""
    if stored.startswith("scrypt$"):
        _, s, h = stored.split("$")
        calc = hashlib.scrypt(pw.encode(), salt=base64.b64decode(s), n=2 ** 14, r=8, p=1, dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(h)), False
    if stored.startswith("$2"):
        calc = _sys_crypt(pw, stored)
        return bool(calc) and hmac.compare_digest(calc, stored), True
    return False, False


def _sys_crypt(pw, salt):
    """crypt() del sistema (sirve para las contraseñas bcrypt que vienen de Supabase)."""
    try:
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            import crypt
        return crypt.crypt(pw, salt)
    except Exception:
        pass
    try:
        import ctypes, ctypes.util
        lib = ctypes.CDLL(ctypes.util.find_library("crypt") or "libcrypt.so.1")
        lib.crypt.restype = ctypes.c_char_p
        lib.crypt.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        r = lib.crypt(pw.encode(), salt.encode())
        return r.decode() if r else None
    except Exception:
        return None


# ------------------------------------------------------------------ sesiones y límites
def new_session(user_id):
    token = secrets.token_urlsafe(32)
    th = hashlib.sha256(token.encode()).hexdigest()
    db().execute("insert into sessions values(?,?,?,?)", (th, user_id, now_iso(), time.time()))
    db().commit()
    return token


def user_from_token(token):
    if not token:
        return None
    th = hashlib.sha256(token.encode()).hexdigest()
    c = db()
    row = c.execute("select user_id, last_seen from sessions where token_hash=?", (th,)).fetchone()
    if not row:
        return None
    if time.time() - row["last_seen"] > SESSION_DAYS * 86400:
        c.execute("delete from sessions where token_hash=?", (th,))
        c.commit()
        return None
    if time.time() - row["last_seen"] > 3600:
        c.execute("update sessions set last_seen=? where token_hash=?", (time.time(), th))
        c.commit()
    return c.execute("select * from users where id=?", (row["user_id"],)).fetchone()


_fails = {}
_fails_lock = threading.Lock()


def too_many_fails(key):
    with _fails_lock:
        lst = [t for t in _fails.get(key, []) if time.time() - t < 900]
        _fails[key] = lst
        return len(lst) >= 10


def add_fail(key):
    with _fails_lock:
        _fails.setdefault(key, []).append(time.time())


# ------------------------------------------------------------------ descargas firmadas
def sign(rid, exp, uid=""):
    msg = ("%s:%d" % (rid, exp)) if not uid else ("%s:%s:%d" % (rid, uid, exp))
    return hmac.new(SECRET, msg.encode(), hashlib.sha256).hexdigest()[:32]


def download_url(rid, name="app", uid=""):
    exp = int(time.time()) + DOWNLOAD_HOURS * 3600
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name) or "app"
    if uid:
        return "%s/dl/%s/%s/%d/%s/%s.apk" % (PUBLIC_URL, rid, uid, exp, sign(rid, exp, uid), safe)
    return "%s/dl/%s/%d/%s/%s.apk" % (PUBLIC_URL, rid, exp, sign(rid, exp), safe)


# ------------------------------------------------------------------ vistas para la app
def release_json(r, pkg, uid=""):
    d = dict(r)
    if d.get("apk_path"):
        d["apk_url"] = download_url(d["id"], pkg, uid)
    return d


def apps_for(user):
    c = db()
    if user["is_admin"]:
        apps = c.execute("select * from apps order by name").fetchall()
    elif is_expired(user):
        apps = []
    else:
        apps = c.execute(
            "select * from apps where is_public=1 or id in (select app_id from app_access where user_id=?) order by name",
            (user["id"],)).fetchall()
    out = []
    for a in apps:
        d = dict(a)
        d["is_public"] = bool(d["is_public"])
        rels = c.execute("select * from releases where app_id=? order by version_code desc", (a["id"],)).fetchall()
        d["releases"] = [release_json(r, a["package_name"], user["id"]) for r in rels]
        out.append(d)
    return out


def profile_json(u):
    return {"id": u["id"], "email": u["email"], "display_name": u["display_name"],
            "client_number": u["client_number"], "expires_at": u["expires_at"],
            "is_admin": bool(u["is_admin"]), "created_at": u["created_at"]}


# ------------------------------------------------------------------ consultas del panel (solo admin)
TABLES = {
    # tabla del panel: (tabla real, columnas visibles, columnas editables, permite insertar, permite borrar)
    "profiles": ("users", ["id", "email", "display_name", "client_number", "phone", "expires_at", "is_admin", "created_at"],
                 ["display_name", "client_number", "phone", "expires_at", "is_admin"], False, False),
    "apps": ("apps", ["id", "package_name", "name", "description", "icon_url", "is_public", "created_at"],
             ["package_name", "name", "description", "icon_url", "is_public"], True, True),
    "releases": ("releases", ["id", "app_id", "version_code", "version_name", "apk_path", "apk_url",
                              "size_bytes", "changelog", "created_at"],
                 ["app_id", "version_code", "version_name", "apk_path", "apk_url", "size_bytes", "changelog"], True, True),
    "app_access": ("app_access", ["user_id", "app_id"], ["user_id", "app_id"], True, True),
}
BOOL_COLS = {"is_admin", "is_public"}
TS_COLS = {"expires_at"}


class ApiError(Exception):
    def __init__(self, msg, code=400):
        super().__init__(msg)
        self.code = code


def row_out(table, row, cols):
    d = {k: row[k] for k in cols}
    for b in BOOL_COLS & set(cols):
        d[b] = bool(d[b])
    return d


def admin_db(q):
    name = q.get("table")
    if name not in TABLES:
        raise ApiError("Tabla desconocida")
    real, cols, editable, can_insert, can_delete = TABLES[name]
    op = q.get("op", "select")
    c = db()
    where, args = [], []
    for col, val in q.get("filters", []):
        if col not in cols:
            raise ApiError("Columna desconocida: %s" % col)
        if col in BOOL_COLS and isinstance(val, bool):
            val = int(val)
        where.append("%s=?" % col)
        args.append(val)
    wsql = (" where " + " and ".join(where)) if where else ""

    def fetch(sql_where, sql_args):
        sql = "select %s from %s%s" % (",".join(cols), real, sql_where)
        order = q.get("order")
        if order and order[0] in cols:
            sql += " order by %s %s" % (order[0], "asc" if order[1] else "desc")
        rows = [row_out(name, r, cols) for r in c.execute(sql, sql_args).fetchall()]
        if name == "apps" and "releases" in (q.get("embed") or []):
            for a in rows:
                a["releases"] = [row_out("releases", r, TABLES["releases"][1]) for r in c.execute(
                    "select * from releases where app_id=? order by version_code desc", (a["id"],)).fetchall()]
        return rows

    def clean(values):
        out = {}
        for k, v in values.items():
            if k not in editable and not (k == "id" and op == "insert"):
                continue
            if k in BOOL_COLS:
                v = 1 if v else 0
            if k in TS_COLS:
                v = norm_ts(v)
            if v == "" and k in ("client_number", "phone"):
                v = None
            out[k] = v
        return out

    try:
        if op == "select":
            return fetch(wsql, args)
        if op == "insert":
            if not can_insert:
                raise ApiError("No permitido")
            items = q.get("values")
            items = items if isinstance(items, list) else [items]
            ids = []
            for it in items:
                v = clean(it or {})
                if "id" in cols:
                    v.setdefault("id", str(uuid.uuid4()))
                if "created_at" in cols:
                    v["created_at"] = now_iso()
                if name == "releases" and not (v.get("apk_path") or v.get("apk_url")):
                    raise ApiError("La versión necesita un archivo o un enlace")
                keys = list(v)
                c.execute("insert into %s(%s) values(%s)" % (real, ",".join(keys), ",".join("?" * len(keys))),
                          [v[k] for k in keys])
                ids.append(v.get("id"))
            c.commit()
            if "id" in cols:
                return fetch(" where id in (%s)" % ",".join("?" * len(ids)), ids)
            return []
        if op == "update":
            if not where:
                raise ApiError("Falta indicar qué fila cambiar")
            v = clean(q.get("values") or {})
            if not v:
                return []
            if name == "profiles" and "is_admin" in v and not v["is_admin"]:
                raise ApiError("Para quitar un administrador hazlo desde el servidor")
            c.execute("update %s set %s%s" % (real, ",".join("%s=?" % k for k in v), wsql), list(v.values()) + args)
            c.commit()
            return fetch(wsql, args)
        if op == "delete":
            if not can_delete or not where:
                raise ApiError("No permitido")
            if name == "apps":
                ids = [r["id"] for r in c.execute("select id from apps" + wsql, args).fetchall()]
                for i in ids:
                    c.execute("delete from releases where app_id=?", (i,))
                    c.execute("delete from app_access where app_id=?", (i,))
            c.execute("delete from %s%s" % (real, wsql), args)
            c.commit()
            return []
    except sqlite3.IntegrityError as e:
        c.rollback()
        msg = str(e)
        if "client_number" in msg:
            raise ApiError("Ese número de cliente ya existe")
        if "package_name" in msg:
            raise ApiError("Ya existe una app con ese paquete")
        if "version_code" in msg:
            raise ApiError("Esa versión ya existe")
        raise ApiError("Dato repetido o inválido: %s" % msg)
    raise ApiError("Operación desconocida")


def admin_stats():
    c = db()
    now = datetime.now(timezone.utc)
    fmt = "%Y-%m-%dT%H:%M:%S+00:00"
    n, soon, d30 = now.strftime(fmt), (now + timedelta(days=5)).strftime(fmt), (now - timedelta(days=30)).strftime(fmt)
    users = c.execute("select id, expires_at from users where is_admin=0").fetchall()
    exp = [u for u in users if u["expires_at"] and u["expires_at"] <= n]
    soon_l = [u for u in users if u["expires_at"] and n < u["expires_at"] <= soon]
    per_app = {r["app_id"]: r["n"] for r in c.execute(
        "select app_id, count(*) n from downloads group by app_id").fetchall()}
    per_app_30 = {r["app_id"]: r["n"] for r in c.execute(
        "select app_id, count(*) n from downloads where at>=? group by app_id", (d30,)).fetchall()}
    recent = [dict(r) for r in c.execute(
        "select d.at, d.app_id, d.user_id, a.name app_name, u.display_name, u.client_number, u.email "
        "from downloads d left join apps a on a.id=d.app_id left join users u on u.id=d.user_id "
        "order by d.at desc limit 12").fetchall()]
    last_seen = {r["user_id"]: datetime.fromtimestamp(r["t"], timezone.utc).strftime(fmt) for r in c.execute(
        "select user_id, max(last_seen) t from sessions group by user_id").fetchall()}
    return {
        "clients": len(users), "expired": len(exp), "expiring": len(soon_l),
        "no_expiry": sum(1 for u in users if not u["expires_at"]),
        "apps": c.execute("select count(*) from apps").fetchone()[0],
        "versions": c.execute("select count(*) from releases").fetchone()[0],
        "downloads": c.execute("select count(*) from downloads").fetchone()[0],
        "downloads_30": c.execute("select count(*) from downloads where at>=?", (d30,)).fetchone()[0],
        "per_app": per_app, "per_app_30": per_app_30, "recent": recent, "last_seen": last_seen,
    }


EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


def admin_rpc(name, args, me):
    c = db()
    if name == "crear_cliente":
        email = (args.get("p_email") or "").strip().lower()
        pw = args.get("p_password") or ""
        if not EMAIL_RE.match(email):
            raise ApiError("El correo no es válido")
        if len(pw) < 6:
            raise ApiError("La contraseña debe tener al menos 6 caracteres")
        if c.execute("select 1 from users where email=?", (email,)).fetchone():
            raise ApiError("Ya existe un cliente con ese correo")
        uid = str(uuid.uuid4())
        c.execute("insert into users(id,email,pass,created_at) values(?,?,?,?)", (uid, email, hash_pw(pw), now_iso()))
        for a in args.get("p_apps") or []:
            c.execute("insert or ignore into app_access values(?,?)", (uid, a))
        c.commit()
        return uid
    if name == "cambiar_clave_cliente":
        pw = args.get("p_password") or ""
        if len(pw) < 6:
            raise ApiError("La contraseña debe tener al menos 6 caracteres")
        c.execute("update users set pass=? where id=?", (hash_pw(pw), args.get("p_user")))
        c.execute("delete from sessions where user_id=?", (args.get("p_user"),))
        c.commit()
        return None
    if name == "eliminar_cliente":
        uid = args.get("p_user")
        if uid == me["id"]:
            raise ApiError("No puedes eliminar tu propia cuenta")
        u = c.execute("select is_admin from users where id=?", (uid,)).fetchone()
        if u and u["is_admin"]:
            raise ApiError("No se puede eliminar a un administrador desde el panel")
        for sql in ("delete from sessions where user_id=?", "delete from app_access where user_id=?",
                    "delete from users where id=?"):
            c.execute(sql, (uid,))
        c.commit()
        return None
    raise ApiError("Función desconocida", 404)


def safe_file(bucket, path):
    if bucket not in BUCKETS:
        raise ApiError("Carpeta desconocida", 404)
    path = urllib.parse.unquote(path).lstrip("/")
    full = os.path.realpath(os.path.join(FILES, bucket, path))
    root = os.path.realpath(os.path.join(FILES, bucket))
    if not full.startswith(root + os.sep):
        raise ApiError("Ruta inválida")
    return full


CTYPES = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".webp": "image/webp",
          ".gif": "image/gif", ".apk": "application/vnd.android.package-archive", ".html": "text/html; charset=utf-8"}


# ------------------------------------------------------------------ servidor HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "TiendaWalker/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *a):
        if os.environ.get("TIENDA_LOG"):
            sys.stderr.write("%s %s\n" % (self.client_ip(), fmt % a))

    def client_ip(self):
        xff = self.headers.get("X-Forwarded-For", "")
        return xff.split(",")[0].strip() or self.client_address[0]

    # --- respuestas
    def cors(self):
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")

    def send_json(self, data, code=200):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(code)
        self.cors()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def send_err(self, msg, code=400):
        self.send_json({"error": msg}, code)

    def send_file(self, full, download_name=None, cache=False):
        if not os.path.isfile(full):
            return self.send_err("Archivo no encontrado", 404)
        size = os.path.getsize(full)
        self.send_response(200)
        self.cors()
        self.send_header("Content-Type", CTYPES.get(os.path.splitext(full)[1].lower(), "application/octet-stream"))
        self.send_header("Content-Length", str(size))
        if download_name:
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % download_name)
        self.send_header("Cache-Control", "public, max-age=86400" if cache else "no-store")
        self.end_headers()
        if self.command == "HEAD":
            return
        with open(full, "rb") as f:
            shutil.copyfileobj(f, self.wfile, 256 * 1024)

    # --- entrada
    def read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n > 5 * 1024 * 1024:
            raise ApiError("Demasiado grande")
        raw = self.rfile.read(n) if n else b"{}"
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            raise ApiError("JSON inválido")

    def token(self):
        a = self.headers.get("Authorization", "")
        return a[7:].strip() if a.lower().startswith("bearer ") else None

    def need_user(self):
        u = user_from_token(self.token())
        if not u:
            raise ApiError("Tu sesión expiró. Vuelve a entrar.", 401)
        return u

    def need_admin(self):
        u = self.need_user()
        if not u["is_admin"]:
            raise ApiError("Solo administradores", 403)
        return u

    # --- métodos
    def do_OPTIONS(self):
        self.send_response(204)
        self.cors()
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        self.route("GET")

    def do_POST(self):
        self.route("POST")

    def do_PUT(self):
        self.route("PUT")

    def route(self, method):
        path = urllib.parse.urlsplit(self.path).path
        if path.startswith("/tienda/"):
            path = path[len("/tienda"):]
        try:
            # ----- públicas
            if method == "GET" and path == "/api/ping":
                return self.send_json({"ok": True, "servicio": "Tienda Walker"})
            if method == "GET" and path in ("/", "/panel", "/panel/"):
                return self.send_file(os.path.join(BASE_DIR, "panel.html"))
            m = re.match(r"^/files/icons/(.+)$", path)
            if method == "GET" and m:
                return self.send_file(safe_file("icons", m.group(1)), cache=True)
            m = (re.match(r"^/dl/([\w-]+)/([\w-]+)/(\d+)/([0-9a-f]+)/[^/]*$", path)
                 or re.match(r"^/dl/([\w-]+)/()(\d+)/([0-9a-f]+)/[^/]*$", path))
            if method in ("GET", "HEAD") and m:
                rid, uid, exp, sig = m.group(1), m.group(2), int(m.group(3)), m.group(4)
                if exp < time.time() or not hmac.compare_digest(sig, sign(rid, exp, uid)):
                    return self.send_err("El enlace de descarga venció. Toca Actualizar en la tienda.", 403)
                r = db().execute("select r.apk_path, r.app_id, a.package_name from releases r join apps a on a.id=r.app_id "
                                 "where r.id=?", (rid,)).fetchone()
                if not r or not r["apk_path"]:
                    return self.send_err("Archivo no encontrado", 404)
                if self.command == "GET" and not self.headers.get("Range", "").replace("bytes=0-", ""):
                    db().execute("insert into downloads values(?,?,?,?)", (r["app_id"], rid, uid or None, now_iso()))
                    db().commit()
                return self.send_file(safe_file("apks", r["apk_path"]), r["package_name"] + ".apk")

            if method == "POST" and path == "/api/login":
                body = self.read_json()
                email = (body.get("email") or "").strip().lower()
                pw = body.get("password") or ""
                key = self.client_ip() + "|" + email
                if too_many_fails(key) or too_many_fails(self.client_ip()):
                    return self.send_err("Demasiados intentos. Espera 15 minutos.", 429)
                u = db().execute("select * from users where email=?", (email,)).fetchone()
                ok, rehash = check_pw(pw, u["pass"]) if u else (False, False)
                if not ok:
                    add_fail(key)
                    add_fail(self.client_ip())
                    return self.send_err("Correo o contraseña incorrectos", 400)
                if rehash:
                    db().execute("update users set pass=? where id=?", (hash_pw(pw), u["id"]))
                    db().commit()
                return self.send_json({"token": new_session(u["id"]), "user": {"id": u["id"], "email": u["email"]}})

            # ----- con sesión
            if method == "POST" and path == "/api/logout":
                t = self.token()
                if t:
                    db().execute("delete from sessions where token_hash=?", (hashlib.sha256(t.encode()).hexdigest(),))
                    db().commit()
                return self.send_json({"ok": True})
            if method == "GET" and path == "/api/me":
                return self.send_json(profile_json(self.need_user()))
            if method == "GET" and path == "/api/apps":
                return self.send_json(apps_for(self.need_user()))

            # ----- solo administradores
            if method == "POST" and path == "/api/admin/db":
                self.need_admin()
                return self.send_json({"data": admin_db(self.read_json())})
            if method == "GET" and path == "/api/admin/stats":
                self.need_admin()
                return self.send_json({"data": admin_stats()})
            m = re.match(r"^/api/admin/rpc/(\w+)$", path)
            if method == "POST" and m:
                me = self.need_admin()
                return self.send_json({"data": admin_rpc(m.group(1), self.read_json(), me)})
            m = re.match(r"^/api/admin/files/(\w+)/(.+)$", path)
            if m and method == "PUT":
                self.need_admin()
                full = safe_file(m.group(1), m.group(2))
                n = int(self.headers.get("Content-Length") or 0)
                if n <= 0:
                    raise ApiError("Archivo vacío")
                os.makedirs(os.path.dirname(full), exist_ok=True)
                tmp = full + ".subiendo"
                left = n
                with open(tmp, "wb") as f:
                    while left > 0:
                        chunk = self.rfile.read(min(left, 256 * 1024))
                        if not chunk:
                            raise ApiError("La subida se cortó")
                        f.write(chunk)
                        left -= len(chunk)
                os.replace(tmp, full)
                return self.send_json({"data": {"path": m.group(2)}})
            if m and method == "GET":
                self.need_admin()
                return self.send_file(safe_file(m.group(1), m.group(2)))
            if method == "POST" and path == "/api/admin/files-delete":
                self.need_admin()
                body = self.read_json()
                for p in body.get("paths") or []:
                    full = safe_file(body.get("bucket"), p)
                    if os.path.isfile(full):
                        os.remove(full)
                return self.send_json({"data": None})

            return self.send_err("No encontrado", 404)
        except ApiError as e:
            return self.send_err(str(e), e.code)
        except (BrokenPipeError, ConnectionResetError):
            return
        except Exception as e:
            sys.stderr.write("ERROR %s %s: %r\n" % (method, path, e))
            try:
                return self.send_err("Error interno del servidor", 500)
            except Exception:
                return


def crear_admin():
    import getpass
    init_db()
    email = input("Correo del administrador: ").strip().lower()
    if not EMAIL_RE.match(email):
        print("Correo inválido")
        return
    pw = getpass.getpass("Contraseña nueva (no se ve al escribir): ")
    if len(pw) < 6:
        print("Debe tener al menos 6 caracteres")
        return
    c = db()
    u = c.execute("select id from users where email=?", (email,)).fetchone()
    if u:
        c.execute("update users set pass=?, is_admin=1 where id=?", (hash_pw(pw), u["id"]))
    else:
        c.execute("insert into users(id,email,pass,is_admin,created_at) values(?,?,?,1,?)",
                  (str(uuid.uuid4()), email, hash_pw(pw), now_iso()))
    c.commit()
    print("Listo: %s es administrador." % email)


def main():
    init_db()
    srv = ThreadingHTTPServer((os.environ.get("TIENDA_HOST", "0.0.0.0"), PORT), Handler)
    srv.daemon_threads = True
    print("Tienda Walker escuchando en el puerto %d (%s)" % (PORT, PUBLIC_URL), flush=True)
    srv.serve_forever()


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "crear-admin":
        crear_admin()
    else:
        main()
TIENDA_FIN_ARCHIVO

cat > /opt/tienda/migrar.py <<'TIENDA_FIN_ARCHIVO'
#!/usr/bin/env python3
"""Copia todo desde Supabase al servidor propio: clientes (con sus PIN y contraseñas),
apps, versiones, APK, logos y accesos. Se puede correr más de una vez.

Uso:  python3 /opt/tienda/migrar.py
"""
import getpass, json, os, sys, urllib.error, urllib.parse, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import server as S  # noqa: E402

SUPA = "https://ncfhkhnqqmtyzryqecrb.supabase.co"
KEY = "sb_publishable_qYXYXxhIe7g8A7lN4uQPIQ_FRDTQZlH"
token = None
creds = None


def call(method, path, body=None, raw=False):
    global token
    for intento in (1, 2):
        h = {"apikey": KEY}
        if token:
            h["Authorization"] = "Bearer " + token
        data = None
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        req = urllib.request.Request(SUPA + path, data=data, headers=h, method=method)
        try:
            with urllib.request.urlopen(req, timeout=300) as r:
                return r.read() if raw else json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            msg = e.read().decode(errors="replace")
            if e.code in (401, 403) and intento == 1 and creds and "token" not in path:
                login(*creds)
                continue
            raise RuntimeError("Supabase respondió %s: %s" % (e.code, msg[:300]))


def login(email, pw):
    global token
    token = None
    r = call("POST", "/auth/v1/token?grant_type=password", {"email": email, "password": pw})
    token = r["access_token"]


def main():
    global creds
    print("== Copiar la tienda desde Supabase a este servidor ==")
    print("(Supabase tiene que estar activo: si está pausado, toca 'Resume project' primero)\n")
    email = input("Tu correo de administrador en Supabase: ").strip()
    pw = getpass.getpass("Tu contraseña de Supabase (no se ve al escribir): ")
    creds = (email, pw)
    try:
        login(email, pw)
    except RuntimeError as e:
        print("\nNo pude entrar a Supabase:", e)
        print("Revisa el correo y la contraseña, y que el proyecto no esté pausado.")
        return 1

    print("Leyendo datos…")
    try:
        data = call("POST", "/rest/v1/rpc/exportar_todo", {})
    except RuntimeError as e:
        if "exportar_todo" in str(e) or "PGRST202" in str(e):
            print("\nFalta un paso en Supabase: corre el SQL de 'exportar_todo' en el SQL Editor.")
        else:
            print("\nError:", e)
        return 1
    if isinstance(data, list) and data and isinstance(data[0], dict) and "exportar_todo" in data[0]:
        data = data[0]["exportar_todo"]
    users = data.get("users") or []
    profiles = {p["id"]: p for p in (data.get("profiles") or [])}
    apps = data.get("apps") or []
    releases = data.get("releases") or []
    access = data.get("access") or []
    print("Encontré: %d usuarios, %d apps, %d versiones, %d accesos." % (len(users), len(apps), len(releases), len(access)))

    S.init_db()
    c = S.db()
    if c.execute("select count(*) from apps").fetchone()[0] or c.execute("select count(*) from users").fetchone()[0]:
        r = input("\nEste servidor ya tiene datos. ¿Reemplazarlos con los de Supabase? (s/n): ").strip().lower()
        if r != "s":
            print("Cancelado. No cambié nada.")
            return 0
        for t in ("sessions", "app_access", "releases", "apps", "users"):
            c.execute("delete from %s" % t)
        c.commit()

    # --- usuarios (las contraseñas y PIN se mantienen)
    for u in users:
        p = profiles.get(u["id"], {})
        c.execute("insert into users(id,email,pass,display_name,client_number,expires_at,is_admin,created_at) "
                  "values(?,?,?,?,?,?,?,?)",
                  (u["id"], (u["email"] or "").lower(), u.get("hash") or "!", p.get("display_name"),
                   p.get("client_number"), S.norm_ts(p.get("expires_at")), 1 if p.get("is_admin") else 0,
                   S.norm_ts(u.get("created_at")) or S.now_iso()))
    c.commit()
    print("✓ Usuarios copiados")

    # --- apps y logos
    marker = "/storage/v1/object/public/icons/"
    for a in apps:
        icon = a.get("icon_url")
        if icon and marker in icon:
            rel = urllib.parse.unquote(icon.split(marker, 1)[1])
            try:
                with urllib.request.urlopen(icon, timeout=60) as r:
                    dest = S.safe_file("icons", rel)
                    os.makedirs(os.path.dirname(dest), exist_ok=True)
                    open(dest, "wb").write(r.read())
                icon = "%s/files/icons/%s" % (S.PUBLIC_URL, urllib.parse.quote(rel))
            except Exception as e:
                print("  ! No pude copiar el logo de %s (%s)" % (a["name"], e))
        c.execute("insert into apps(id,package_name,name,description,icon_url,is_public,created_at) values(?,?,?,?,?,?,?)",
                  (a["id"], a["package_name"], a["name"], a.get("description"), icon, 1 if a.get("is_public") else 0,
                   S.norm_ts(a.get("created_at")) or S.now_iso()))
    c.commit()
    print("✓ Apps y logos copiados")

    # --- versiones y APK
    ok = fail = 0
    for i, r in enumerate(releases, 1):
        path = r.get("apk_path")
        if path:
            print("  Descargando APK %d de %d: %s …" % (i, len(releases), path), flush=True)
            try:
                blob = call("GET", "/storage/v1/object/authenticated/apks/" + urllib.parse.quote(path), raw=True)
                dest = S.safe_file("apks", path)
                os.makedirs(os.path.dirname(dest), exist_ok=True)
                open(dest, "wb").write(blob)
            except Exception as e:
                print("  ! No pude bajar %s: %s" % (path, e))
                if not r.get("apk_url"):
                    fail += 1
                    continue
                path = None
        c.execute("insert into releases(id,app_id,version_code,version_name,apk_path,apk_url,size_bytes,changelog,created_at) "
                  "values(?,?,?,?,?,?,?,?,?)",
                  (r["id"], r["app_id"], r["version_code"], r["version_name"], path, r.get("apk_url"),
                   r.get("size_bytes"), r.get("changelog"), S.norm_ts(r.get("created_at")) or S.now_iso()))
        ok += 1
    c.commit()
    print("✓ Versiones copiadas: %d%s" % (ok, (" (%d fallaron)" % fail) if fail else ""))

    for x in access:
        c.execute("insert or ignore into app_access values(?,?)", (x["user_id"], x["app_id"]))
    c.commit()
    print("✓ Accesos copiados")
    print("\nListo. Todo quedó en este servidor. Ya puedes entrar al panel nuevo.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\nCancelado.")
TIENDA_FIN_ARCHIVO

cat > /opt/tienda/panel.html <<'TIENDA_FIN_ARCHIVO'
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#070B14">
<title>Tienda Walker · Panel</title>
<link rel="icon" type="image/png" href="data:image/png;base64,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">
<style>
:root{--bg:#070B14;--card:#0F1729;--card2:#16213A;--line:#22304F;--ink:#EEF2FA;--mute:#93A1BD;--blue:#2F7BFF;--blue2:#1B4FB8;--red:#E53935;--amber:#F5A524;--green:#2FBF71}
*{box-sizing:border-box;min-width:0}
html,body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif}
button,input,select,textarea{font:inherit;color:inherit}
input,select,textarea{width:100%;padding:11px 12px;border-radius:10px;border:1px solid var(--line);background:#0B1222;font-size:16px}
input:focus,select:focus,textarea:focus{outline:2px solid var(--blue);outline-offset:-1px}
textarea{min-height:76px;resize:vertical}
label.f{display:block;font-size:13px;color:var(--mute);margin:12px 0 5px}
.btn{display:inline-flex;align-items:center;justify-content:center;gap:6px;min-height:42px;padding:9px 16px;border-radius:10px;border:1px solid transparent;background:var(--blue);color:#fff;font-weight:600;cursor:pointer;white-space:nowrap;text-decoration:none}
.btn:hover{filter:brightness(1.08)}.btn:disabled{opacity:.5;cursor:default}
.btn.ghost{background:transparent;border-color:var(--line);color:var(--ink)}
.btn.danger{background:transparent;border-color:#5a2324;color:#ff8a87}
.btn.sm{min-height:34px;padding:5px 11px;font-size:13px}
.btn.wa{background:#1FA855}
.hidden{display:none!important}
.muted{color:var(--mute)}.small{font-size:13px}
.err{color:#ff8a87;font-size:14px;margin-top:8px;white-space:pre-wrap}
.ok{color:#5be39a;font-size:14px;margin-top:8px}
.pill{display:inline-block;font-size:12px;font-weight:600;padding:2px 9px;border-radius:99px;background:#1d2a47;color:#b9c6e3;white-space:nowrap}
.pill.green{background:#123726;color:#5be39a}.pill.amber{background:#3a2c0e;color:#ffc65c}.pill.red{background:#3d1516;color:#ff8a87}.pill.blue{background:#13284f;color:#8fb6ff}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
.grow{flex:1}
@media (prefers-reduced-motion:reduce){*,*::before,*::after{animation:none!important;transition:none!important}}
</style>
</head>
<body>

<!-- ============ Ingreso ============ -->
<style>
#login{min-height:100vh;display:grid;place-items:center;padding:24px;background:radial-gradient(ellipse at 50% 0%,#12306f 0%,var(--bg) 60%)}
#login .box{width:100%;max-width:380px;background:var(--card);border:1px solid var(--line);border-radius:20px;padding:28px 24px;box-shadow:0 20px 60px #0008}
#login img{width:112px;height:112px;border-radius:24px;display:block;margin:0 auto 10px}
#login h1{text-align:center;font-size:24px;margin:6px 0 2px}
</style>
<section id="login" class="hidden">
  <div class="box">
    <img src="data:image/png;base64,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" alt="">
    <h1>Tienda Walker</h1>
    <p class="muted" style="text-align:center;margin:0 0 8px">Panel de administración</p>
    <form id="loginForm">
      <label class="f" for="lEmail">Correo</label><input id="lEmail" type="email" autocomplete="username" required>
      <label class="f" for="lPass">Contraseña</label><input id="lPass" type="password" autocomplete="current-password" required>
      <button class="btn" style="width:100%;margin-top:18px" id="lBtn">Entrar</button>
      <div id="lErr" class="err"></div>
    </form>
    <details style="margin-top:16px" class="small muted"><summary>Servidor</summary>
      <input id="lServer" type="text" style="margin-top:8px"><button class="btn ghost sm" style="margin-top:8px" id="lServerSave" type="button">Guardar</button>
    </details>
  </div>
</section>

<!-- ============ App ============ -->
<style>
header{position:sticky;top:0;z-index:20;background:#070B14ee;backdrop-filter:blur(8px);border-bottom:1px solid var(--line)}
header .in{max-width:1180px;margin:0 auto;display:flex;align-items:center;gap:12px;padding:10px 16px}
header img{width:38px;height:38px;border-radius:9px}
header b{font-size:17px}
nav.tabs{display:flex;gap:4px;margin-left:18px}
nav.tabs button{background:none;border:0;color:var(--mute);padding:9px 14px;border-radius:9px;font-weight:600;cursor:pointer}
nav.tabs button.on{background:var(--card2);color:var(--ink)}
main{max-width:1180px;margin:0 auto;padding:18px 16px 110px}
h2{font-size:22px;margin:4px 0 14px}
h3{font-size:16px;margin:0 0 10px}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:16px}
.bottom{display:none}
@media (max-width:760px){
  nav.tabs{display:none}
  .bottom{display:flex;position:fixed;bottom:0;left:0;right:0;z-index:20;background:#0B1222;border-top:1px solid var(--line);padding:6px 6px calc(6px + env(safe-area-inset-bottom))}
  .bottom button{flex:1;background:none;border:0;color:var(--mute);padding:8px 4px;border-radius:10px;font-size:12px;font-weight:600;display:flex;flex-direction:column;align-items:center;gap:2px;cursor:pointer}
  .bottom button.on{color:#fff;background:var(--card2)}
  .bottom svg{width:22px;height:22px}
  header .who{display:none}
}
</style>
<div id="app" class="hidden">
<header><div class="in">
  <img src="data:image/png;base64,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" alt=""><b>Tienda Walker</b>
  <nav class="tabs" id="tabsTop">
    <button data-tab="inicio" class="on">Inicio</button><button data-tab="apps">Apps</button><button data-tab="clientes">Clientes</button>
  </nav>
  <span class="grow"></span>
  <span class="who muted small" id="who"></span>
  <button class="btn ghost sm" id="logout">Salir</button>
</div></header>

<main>
<!-- ---------- Inicio ---------- -->
<style>
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:16px}
.tile{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px 16px;cursor:pointer;text-align:left;color:inherit}
.tile .n{font-size:34px;font-weight:800;line-height:1.1;margin-top:4px}
.tile .l{color:var(--mute);font-size:13px}
.tile.red .n{color:#ff6b67}.tile.amber .n{color:#ffc65c}.tile.green .n{color:#5be39a}.tile.blue .n{color:#8fb6ff}
.two{display:grid;grid-template-columns:1.15fr 1fr;gap:14px;align-items:start}
@media (max-width:900px){.two{grid-template-columns:1fr}}
.list .it{display:flex;align-items:center;gap:10px;padding:10px 0;border-top:1px solid var(--line)}
.list .it:first-child{border-top:0}
.bar{height:9px;border-radius:9px;background:#1a2642;overflow:hidden;margin-top:5px}
.bar i{display:block;height:100%;background:linear-gradient(90deg,var(--blue),#6aa3ff)}
.ic{width:40px;height:40px;border-radius:11px;object-fit:cover;background:#1d2a47;display:grid;place-items:center;font-weight:800;color:#8fb6ff;flex:none}
</style>
<section id="v-inicio">
  <h2>Resumen</h2>
  <div class="tiles" id="tiles"></div>
  <div class="two">
    <div class="card"><h3>Vencen pronto o ya vencieron</h3><div class="list" id="dueList"></div></div>
    <div style="display:grid;gap:14px;align-content:start">
      <div class="card"><h3>Apps más descargadas <span class="muted small">(30 días)</span></h3><div id="topApps"></div></div>
      <div class="card"><h3>Últimas descargas</h3><div class="list" id="recent"></div></div>
    </div>
  </div>
</section>

<!-- ---------- Apps ---------- -->
<style>
.toolbar{display:flex;gap:10px;flex-wrap:wrap;align-items:center;margin-bottom:14px}
.toolbar input{max-width:320px}.toolbar select{width:auto}
.agrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px}
.acard{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px;display:flex;gap:12px;align-items:center;cursor:pointer;text-align:left;color:inherit;width:100%}
.acard:hover{border-color:#36518a}
.acard .ic{width:56px;height:56px;border-radius:14px;font-size:20px}
.acard b{display:block;white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.empty{padding:40px 10px;text-align:center;color:var(--mute)}
</style>
<section id="v-apps" class="hidden">
  <div class="row" style="justify-content:space-between"><h2>Apps <span class="muted small" id="appsCount"></span></h2>
    <button class="btn" id="addApk">+ Agregar APK</button></div>
  <div class="toolbar">
    <input id="appSearch" type="search" placeholder="Buscar app…">
    <select id="appSort"><option value="name">Nombre</option><option value="dl">Más descargadas</option><option value="new">Recientes</option></select>
    <button class="btn ghost hidden" id="fixLogos"></button>
  </div>
  <div class="agrid" id="appGrid"></div>
</section>

<!-- ---------- Clientes ---------- -->
<style>
.chips{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.chip{border:1px solid var(--line);background:none;color:var(--mute);border-radius:99px;padding:6px 13px;font-weight:600;font-size:13px;cursor:pointer}
.chip.on{background:var(--blue);border-color:var(--blue);color:#fff}
.clist{background:var(--card);border:1px solid var(--line);border-radius:16px;overflow:hidden}
.crow{display:flex;align-items:center;gap:12px;padding:12px 14px;border-top:1px solid var(--line)}
.crow:first-child{border-top:0}
.crow input[type=checkbox]{width:20px;height:20px;flex:none;accent-color:var(--blue)}
.crow .main{flex:1;cursor:pointer}
.crow .main b{display:block}
.crow .right{text-align:right;cursor:pointer}
.bulk{position:sticky;bottom:76px;z-index:15;margin-top:12px;background:#13284f;border:1px solid #2c4f95;border-radius:14px;padding:10px 12px;display:flex;gap:8px;flex-wrap:wrap;align-items:center}
@media (min-width:761px){.bulk{bottom:16px}}
</style>
<section id="v-clientes" class="hidden">
  <div class="row" style="justify-content:space-between"><h2>Clientes <span class="muted small" id="cliCount"></span></h2>
    <button class="btn" id="newClient">+ Nuevo cliente</button></div>
  <div class="toolbar"><input id="cliSearch" type="search" placeholder="Buscar por nombre, número o teléfono…"></div>
  <div class="chips" id="chips"></div>
  <div class="clist" id="cliList"></div>
  <div class="bulk hidden" id="bulk">
    <b id="bulkN"></b><span class="grow"></span>
    <button class="btn sm" data-bulk="30">+1 mes</button><button class="btn sm" data-bulk="90">+3 meses</button>
    <button class="btn ghost sm" data-bulk="susp">Suspender</button><button class="btn ghost sm" data-bulk="none">Quitar selección</button>
  </div>
</section>
</main>

<nav class="bottom" id="tabsBottom">
  <button data-tab="inicio" class="on"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 11l9-7 9 7v9a1 1 0 0 1-1 1h-5v-6h-6v6H4a1 1 0 0 1-1-1z"/></svg>Inicio</button>
  <button data-tab="apps"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><rect x="3" y="3" width="7" height="7" rx="2"/><rect x="14" y="3" width="7" height="7" rx="2"/><rect x="3" y="14" width="7" height="7" rx="2"/><rect x="14" y="14" width="7" height="7" rx="2"/></svg>Apps</button>
  <button data-tab="clientes"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="9" cy="8" r="4"/><path d="M2 21c0-4 3-6 7-6s7 2 7 6"/><path d="M17 11a3 3 0 1 0 0-6M22 21c0-3-2-5-5-5.5"/></svg>Clientes</button>
</nav>
</div>

<!-- ============ Ventana (hoja) ============ -->
<style>
#sheetBg{position:fixed;inset:0;background:#000a;z-index:40;display:flex;align-items:center;justify-content:center;padding:16px}
#sheet{width:100%;max-width:560px;max-height:92vh;overflow:auto;background:var(--card);border:1px solid var(--line);border-radius:18px;padding:18px}
#sheet .hd{display:flex;align-items:center;gap:10px;margin-bottom:6px}
#sheet .hd h3{margin:0;font-size:18px;flex:1}
@media (max-width:760px){#sheetBg{align-items:flex-end;padding:0}#sheet{max-width:none;border-radius:18px 18px 0 0;max-height:94vh;padding-bottom:calc(18px + env(safe-area-inset-bottom))}}
.sec{border-top:1px solid var(--line);margin-top:16px;padding-top:14px}
.checks label{display:inline-flex;align-items:center;gap:7px;margin:4px 14px 4px 0;font-size:14px;cursor:pointer}
.checks input{width:18px;height:18px;accent-color:var(--blue)}
.det{background:#0B1222;border:1px solid var(--line);border-radius:12px;padding:10px 12px;margin-top:10px;font-size:14px;display:flex;gap:10px;align-items:center}
.det img{width:52px;height:52px;border-radius:13px;flex:none}
.prog{height:8px;border-radius:8px;background:#1a2642;overflow:hidden;margin-top:10px}.prog i{display:block;height:100%;width:0;background:var(--blue);transition:width .2s}
pre.share{white-space:pre-wrap;background:#0B1222;border:1px solid var(--line);border-radius:10px;padding:10px;font:14px/1.5 system-ui,sans-serif;margin:10px 0}
.vt{width:100%;border-collapse:collapse;font-size:14px}.vt td{padding:8px 4px;border-top:1px solid var(--line);vertical-align:middle}
#toast{position:fixed;left:50%;bottom:90px;white-space:nowrap;max-width:92vw;overflow:hidden;text-overflow:ellipsis;transform:translateX(-50%);background:#1d2a47;border:1px solid #2c4f95;color:#fff;padding:10px 16px;border-radius:12px;z-index:60;font-weight:600;box-shadow:0 10px 30px #0008}
</style>
<div id="sheetBg" class="hidden"><div id="sheet" role="dialog" aria-modal="true">
  <div class="hd"><h3 id="sheetTitle"></h3><button class="btn ghost sm" id="sheetClose" aria-label="Cerrar">✕</button></div>
  <div id="sheetBody"></div>
</div></div>
<div id="toast" class="hidden"></div>
<input id="logoFile" type="file" accept="image/*" class="hidden">

<script>
// ================= Lector de APK: paquete, versión, nombre e icono =================
const ApkReader = (() => {
  const u16 = (d, o) => d.getUint16(o, true), u32 = (d, o) => d.getUint32(o, true);
  const dv = b => new DataView(b.buffer, b.byteOffset, b.byteLength);

  async function inflateRaw(bytes) {
    const ds = new DecompressionStream('deflate-raw');
    const stream = new Blob([bytes]).stream().pipeThrough(ds);
    return new Uint8Array(await new Response(stream).arrayBuffer());
  }

  // ---------- ZIP ----------
  function zipIndex(buf) {
    const d = new DataView(buf);
    let eocd = -1;
    for (let i = buf.byteLength - 22; i >= Math.max(0, buf.byteLength - 66000); i--) {
      if (u32(d, i) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('No es un archivo APK válido');
    const map = new Map(), dec = new TextDecoder();
    let p = u32(d, eocd + 16);
    const count = u16(d, eocd + 10);
    for (let n = 0; n < count && u32(d, p) === 0x02014b50; n++) {
      const nameLen = u16(d, p + 28), extraLen = u16(d, p + 30), commLen = u16(d, p + 32);
      map.set(dec.decode(new Uint8Array(buf, p + 46, nameLen)),
        { method: u16(d, p + 10), csize: u32(d, p + 20), local: u32(d, p + 42) });
      p += 46 + nameLen + extraLen + commLen;
    }
    return map;
  }
  async function zipRead(buf, index, name) {
    const e = index.get(name);
    if (!e) return null;
    const d = new DataView(buf);
    const start = e.local + 30 + u16(d, e.local + 26) + u16(d, e.local + 28);
    const raw = new Uint8Array(buf, start, e.csize);
    if (e.method === 0) return raw.slice();
    if (e.method === 8) return inflateRaw(raw);
    throw new Error('Compresión no soportada');
  }

  // ---------- Tabla de textos ----------
  function readPool(bytes, p) {
    const d = dv(bytes), out = [];
    const hsize = u16(d, p + 2), cnt = u32(d, p + 8), flags = u32(d, p + 16), sStart = u32(d, p + 20);
    const utf8 = (flags & 0x100) !== 0, dec = new TextDecoder();
    for (let i = 0; i < cnt; i++) {
      let o = p + sStart + u32(d, p + hsize + i * 4);
      if (utf8) {
        if (bytes[o++] & 0x80) o++;
        let blen = bytes[o++]; if (blen & 0x80) blen = ((blen & 0x7f) << 8) | bytes[o++];
        out.push(dec.decode(bytes.subarray(o, o + blen)));
      } else {
        let len = u16(d, o); o += 2;
        if (len & 0x8000) { len = ((len & 0x7fff) << 16) | u16(d, o); o += 2; }
        let s = ''; for (let k = 0; k < len; k++) s += String.fromCharCode(u16(d, o + k * 2));
        out.push(s);
      }
    }
    return out;
  }

  // ---------- XML binario de Android -> árbol ----------
  function parseXml(bytes) {
    const d = dv(bytes);
    let strings = [], resIds = [];
    const root = { children: [] }, stack = [root];
    let p = u16(d, 2);
    while (p + 8 <= bytes.length) {
      const type = u16(d, p), size = u32(d, p + 4);
      if (!size) break;
      if (type === 0x0001) strings = readPool(bytes, p);
      else if (type === 0x0180) { for (let o = p + 8; o < p + size; o += 4) resIds.push(u32(d, o)); }
      else if (type === 0x0102) {
        const attrStart = u16(d, p + 24), attrSize = u16(d, p + 26), attrCount = u16(d, p + 28);
        const attrs = [];
        for (let i = 0; i < attrCount; i++) {
          const a = p + 16 + attrStart + i * attrSize;
          const nIdx = u32(d, a + 4), raw = u32(d, a + 8), type = bytes[a + 15], data = u32(d, a + 16);
          attrs.push({ name: strings[nIdx], id: resIds[nIdx], type, data,
            str: raw !== 0xffffffff ? strings[raw] : (type === 0x03 ? strings[data] : null) });
        }
        const node = { name: strings[u32(d, p + 20)], attrs, children: [] };
        stack[stack.length - 1].children.push(node);
        stack.push(node);
      } else if (type === 0x0103) stack.pop();
      p += size;
    }
    return root.children[0];
  }
  const attr = (node, name, id) => node && node.attrs.find(a => (id && a.id === id) || a.name === name);
  const child = (node, name) => node && node.children.find(c => c.name === name);

  // ---------- resources.arsc ----------
  function parseArsc(bytes) {
    const d = dv(bytes);
    let strings = [];
    const values = new Map();
    let p = u16(d, 2);
    while (p + 8 <= bytes.length) {
      const type = u16(d, p), hsize = u16(d, p + 2), size = u32(d, p + 4);
      if (!size) break;
      if (type === 0x0001) strings = readPool(bytes, p);
      else if (type === 0x0200) readPackage(p, hsize, size);
      p += size;
    }
    function readPackage(pp, hsize, psize) {
      const pkgId = u32(d, pp + 8) & 0xff;
      let q = pp + hsize;
      while (q + 8 <= pp + psize) {
        const t = u16(d, q), h = u16(d, q + 2), s = u32(d, q + 4);
        if (!s) break;
        if (t === 0x0201) {
          const typeId = bytes[q + 8], flags = bytes[q + 9], count = u32(d, q + 12), entriesStart = u32(d, q + 16);
          const cfg = q + 20, density = u16(d, cfg + 14), defLocale = u32(d, cfg + 8) === 0;
          const offs = q + h;
          const add = (idx, off) => {
            const e = q + entriesStart + off;
            const ef = u16(d, e + 2);
            let vt, vd;
            if (ef & 0x0008) { vt = ef >> 8; vd = u32(d, e + 4); }        // entrada compacta
            else if (ef & 0x0001) return;                                  // estilo/mapa: no sirve aquí
            else { const es = u16(d, e); vt = bytes[e + es + 3]; vd = u32(d, e + es + 4); }
            const id = ((pkgId << 24) | (typeId << 16) | idx) >>> 0;
            if (!values.has(id)) values.set(id, []);
            values.get(id).push({ type: vt, data: vd, density, defLocale });
          };
          if (flags & 0x01) {
            for (let i = 0; i < count; i++) add(u16(d, offs + i * 4), u16(d, offs + i * 4 + 2) * 4);
          } else if (flags & 0x02) {
            for (let i = 0; i < count; i++) { const o = u16(d, offs + i * 2); if (o !== 0xffff) add(i, o * 4); }
          } else {
            for (let i = 0; i < count; i++) { const o = u32(d, offs + i * 4); if (o !== 0xffffffff) add(i, o); }
          }
        }
        q += s;
      }
    }
    return { strings, values };
  }

  // ---------- Ayudas de valores ----------
  const isColor = t => t >= 0x1c && t <= 0x1f;
  const css = v => `rgba(${(v >>> 16) & 255},${(v >>> 8) & 255},${v & 255},${((v >>> 24) & 255) / 255})`;
  const f32 = v => { const b = new DataView(new ArrayBuffer(4)); b.setUint32(0, v); return b.getFloat32(0); };
  const complex = v => ((v | 0) >> 8) * [1, 1 / 128, 1 / 32768, 1 / 8388608][(v >> 4) & 3];
  const dens = v => (v === 0xfffe || v === 0xffff) ? -1 : (v || 160);

  function makeCtx(buf, index, arsc) {
    const resolve = (type, data, depth = 0) => {
      if (type !== 0x01 || depth > 6) return [{ type, data, density: 0, defLocale: true }];
      const vals = (arsc && arsc.values.get(data >>> 0)) || [];
      return vals.flatMap(v => v.type === 0x01 ? resolve(1, v.data, depth + 1) : [v]);
    };
    const str = a => {
      if (!a) return null;
      if (a.str != null) return a.str;
      const vals = resolve(a.type, a.data).filter(v => v.type === 0x03);
      const v = vals.find(x => x.defLocale) || vals[0];
      return v ? arsc.strings[v.data] : null;
    };
    const num = (a, def) => {
      if (!a) return def;
      const vals = resolve(a.type, a.data);
      const v = vals[0];
      if (!v) return def;
      if (v.type === 0x04) return f32(v.data);
      if (v.type === 0x10 || v.type === 0x11) return v.data | 0;
      if (v.type === 0x05 || v.type === 0x06) return complex(v.data);
      if (v.type === 0x03) { const n = parseFloat(arsc ? arsc.strings[v.data] : a.str); return isNaN(n) ? def : n; }
      return def;
    };
    const color = a => {
      if (!a) return null;
      if (isColor(a.type)) return css(a.data);
      if (a.type === 0x03 && /^#/.test(a.str || '')) return a.str;
      const v = resolve(a.type, a.data).find(x => isColor(x.type));
      return v ? css(v.data) : null;
    };
    return { buf, index, arsc, resolve, str, num, color };
  }

  // Convierte una referencia (@drawable/@mipmap/@color) en una "capa" dibujable
  async function layerFromRef(ctx, a, depth = 0) {
    if (!a || depth > 4) return null;
    if (isColor(a.type)) return { kind: 'color', css: css(a.data) };
    const vals = ctx.resolve(a.type, a.data);
    const files = vals.filter(v => v.type === 0x03).map(v => ({ path: ctx.arsc.strings[v.data], density: v.density }));
    const raster = files.filter(f => /\.(png|webp|jpe?g)$/i.test(f.path)).sort((x, y) => dens(y.density) - dens(x.density));
    if (raster.length) return { kind: 'bitmap', path: raster[0].path };
    const xml = files.find(f => /\.xml$/i.test(f.path));
    if (xml) return layerFromXml(ctx, xml.path, depth);
    const c = vals.find(v => isColor(v.type));
    return c ? { kind: 'color', css: css(c.data) } : null;
  }
  async function layerFromXml(ctx, path, depth) {
    const bytes = await zipRead(ctx.buf, ctx.index, path);
    return bytes ? layerFromNode(ctx, parseXml(bytes), depth) : null;
  }
  async function layerFromNode(ctx, node, depth = 0) {
    if (!node || depth > 4) return null;
    const inner = async n => {  // drawable="@..." o un elemento hijo
      const a = attr(n, 'drawable', 0x01010199);
      if (a) return layerFromRef(ctx, a, depth + 1);
      return n.children[0] ? layerFromNode(ctx, n.children[0], depth + 1) : null;
    };
    switch (node.name) {
      case 'adaptive-icon': {
        const bg = child(node, 'background'), fg = child(node, 'foreground');
        return { kind: 'adaptive', bg: bg ? await inner(bg) : null, fg: fg ? await inner(fg) : null };
      }
      case 'vector': return { kind: 'vector', node };
      case 'bitmap': return layerFromRef(ctx, attr(node, 'src', 0x01010119), depth + 1);
      case 'inset': {
        const i = attr(node, 'inset', 0x010104b5) || attr(node, 'insetLeft', 0x010101b7);
        let frac = 0;
        if (i && i.type === 0x06) frac = ctx.num(i, 0);
        return { kind: 'inset', frac, inner: await inner(node) };
      }
      case 'layer-list': {
        const list = [];
        for (const it of node.children.filter(c => c.name === 'item')) list.push(await inner(it));
        return { kind: 'layers', list: list.filter(Boolean) };
      }
      case 'shape': {
        const c = ctx.color(attr(child(node, 'solid'), 'color', 0x010101a5));
        return c ? { kind: 'color', css: c } : null;
      }
      case 'color': {
        const c = ctx.color(attr(node, 'color', 0x010101a5));
        return c ? { kind: 'color', css: c } : null;
      }
      default: return null;
    }
  }

  // ---------- Dibujo ----------
  async function draw(ctx, g, layer, x, y, w, h) {
    if (!layer) return;
    if (layer.kind === 'color') { g.fillStyle = layer.css; g.fillRect(x, y, w, h); }
    else if (layer.kind === 'bitmap') {
      const bytes = await zipRead(ctx.buf, ctx.index, layer.path);
      if (!bytes) return;
      const img = await createImageBitmap(new Blob([bytes]));
      g.drawImage(img, x, y, w, h);
    } else if (layer.kind === 'vector') {
      const n = layer.node;
      const vw = ctx.num(attr(n, 'viewportWidth', 0x01010402), 24), vh = ctx.num(attr(n, 'viewportHeight', 0x01010403), 24);
      g.save(); g.translate(x, y); g.scale(w / vw, h / vh);
      drawVector(ctx, g, n.children);
      g.restore();
    } else if (layer.kind === 'inset') {
      const dx = w * layer.frac, dy = h * layer.frac;
      await draw(ctx, g, layer.inner, x + dx, y + dy, w - 2 * dx, h - 2 * dy);
    } else if (layer.kind === 'layers') {
      for (const l of layer.list) await draw(ctx, g, l, x, y, w, h);
    } else if (layer.kind === 'adaptive') {
      // Las capas miden 108dp y solo se ven los 72dp del centro
      const ex = w * 0.25, ey = h * 0.25;
      g.save();
      const r = w * 0.22;
      g.beginPath();
      if (g.roundRect) g.roundRect(x, y, w, h, r); else g.rect(x, y, w, h);
      g.clip();
      g.fillStyle = '#fff'; g.fillRect(x, y, w, h);
      await draw(ctx, g, layer.bg, x - ex, y - ey, w + 2 * ex, h + 2 * ey);
      await draw(ctx, g, layer.fg, x - ex, y - ey, w + 2 * ex, h + 2 * ey);
      g.restore();
    }
  }
  function drawVector(ctx, g, nodes) {
    for (const n of nodes) {
      if (n.name === 'group') {
        const px = ctx.num(attr(n, 'pivotX'), 0), py = ctx.num(attr(n, 'pivotY'), 0);
        g.save();
        g.translate(ctx.num(attr(n, 'translateX'), 0) + px, ctx.num(attr(n, 'translateY'), 0) + py);
        g.rotate(ctx.num(attr(n, 'rotation'), 0) * Math.PI / 180);
        g.scale(ctx.num(attr(n, 'scaleX'), 1), ctx.num(attr(n, 'scaleY'), 1));
        g.translate(-px, -py);
        drawVector(ctx, g, n.children);
        g.restore();
      } else if (n.name === 'clip-path') {
        const pd = ctx.str(attr(n, 'pathData', 0x01010405));
        if (pd) { try { g.clip(new Path2D(pd)); } catch {} }
      } else if (n.name === 'path') {
        const pd = ctx.str(attr(n, 'pathData', 0x01010405));
        if (!pd) continue;
        let p; try { p = new Path2D(pd); } catch { continue; }
        let fill = ctx.color(attr(n, 'fillColor', 0x01010404));
        if (!fill) {  // degradado escrito dentro del vector: usamos su primer color
          const grad = n.children.map(c => child(c, 'gradient')).find(Boolean);
          if (grad) fill = ctx.color(attr(grad, 'startColor', 0x0101019d)) ||
            ctx.color(attr(child(grad, 'item'), 'color', 0x010101a5));
        }
        const evenOdd = (attr(n, 'fillType') || {}).data === 1;
        if (fill) {
          g.globalAlpha = ctx.num(attr(n, 'fillAlpha'), 1);
          g.fillStyle = fill; g.fill(p, evenOdd ? 'evenodd' : 'nonzero');
          g.globalAlpha = 1;
        }
        const stroke = ctx.color(attr(n, 'strokeColor', 0x01010406));
        const sw = ctx.num(attr(n, 'strokeWidth', 0x01010407), 0);
        if (stroke && sw > 0) { g.strokeStyle = stroke; g.lineWidth = sw; g.stroke(p); }
      }
    }
  }

  // ---------- Lo que usa el panel ----------
  async function inspect(blob) {
    const buf = await blob.arrayBuffer();
    const index = zipIndex(buf);
    const manifestBytes = await zipRead(buf, index, 'AndroidManifest.xml');
    if (!manifestBytes) throw new Error('No se encontró AndroidManifest.xml');
    const arscBytes = await zipRead(buf, index, 'resources.arsc').catch(() => null);
    const arsc = arscBytes ? parseArsc(arscBytes) : { strings: [], values: new Map() };
    const ctx = makeCtx(buf, index, arsc);
    const manifest = parseXml(manifestBytes);
    const app = child(manifest, 'application');
    const vc = attr(manifest, 'versionCode', 0x0101021b), vn = attr(manifest, 'versionName', 0x0101021c);
    const info = {
      package: ctx.str(attr(manifest, 'package')),
      versionCode: vc ? (vc.str != null ? Number(vc.str) : vc.data) : null,
      versionName: ctx.str(vn),
      label: ctx.str(attr(app, 'label', 0x01010001)),
      iconLayer: null,
    };
    try {
      info.iconLayer = await layerFromRef(ctx, attr(app, 'icon', 0x01010002)) ||
                       await layerFromRef(ctx, attr(app, 'roundIcon', 0x0101052c));
      if (!info.iconLayer || info.iconLayer.kind === 'color') {
        // Último recurso: buscar un archivo llamado ic_launcher
        const cands = [...index.keys()].filter(n => /ic_launcher[^/]*\.(png|webp)$/i.test(n) && !/foreground|background/i.test(n));
        const order = ['xxxhdpi', 'xxhdpi', 'xhdpi', 'hdpi', 'mdpi'];
        const rank = n => { const k = order.findIndex(o => n.includes(o)); return k < 0 ? 99 : k; };
        cands.sort((a, b) => rank(a) - rank(b));
        if (cands[0]) info.iconLayer = { kind: 'bitmap', path: cands[0] };
      }
    } catch (e) { info.iconError = e.message; }
    info._ctx = ctx;
    return info;
  }

  async function renderIcon(info, size = 192) {
    if (!info.iconLayer || info.iconLayer.kind === 'color') return null;
    const c = document.createElement('canvas');
    c.width = c.height = size;
    const g = c.getContext('2d');
    await draw(info._ctx, g, info.iconLayer, 0, 0, size, size);
    return new Promise(r => c.toBlob(r, 'image/png'));
  }

  async function read(blob) {
    const info = await inspect(blob);
    let iconBlob = null;
    try { iconBlob = await renderIcon(info); } catch (e) { info.iconError = e.message; }
    return { package: info.package, versionCode: info.versionCode, versionName: info.versionName,
             label: info.label, iconBlob, iconError: info.iconError };
  }

  return { read, inspect, _draw: draw, _parseXml: parseXml, _parseArsc: parseArsc };
})();

// ================= App del panel =================
const $ = id => document.getElementById(id);
const show = (el, yes = true) => $(el).classList.toggle('hidden', !yes);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtSize = b => b >= 1048576 ? (b/1048576).toFixed(1) + ' MB' : Math.round(b/1024) + ' KB';



</script>
<script>
{
// ================= Utilidades =================
const $ = id => document.getElementById(id);
const show = (id, on = true) => $(id).classList.toggle('hidden', !on);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const fmtSize = b => !b ? '' : b >= 1048576 ? (b/1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(b/1024)) + ' KB';
const fmtDate = d => d ? new Date(d).toLocaleDateString('es-CL', { day: '2-digit', month: '2-digit', year: 'numeric' }) : '';
const ago = d => { if (!d) return 'nunca'; const m = Math.round((Date.now() - new Date(d)) / 60000);
  if (m < 2) return 'recién'; if (m < 60) return `hace ${m} min`; const h = Math.round(m/60); if (h < 24) return `hace ${h} h`;
  const dd = Math.round(h/24); return dd === 1 ? 'ayer' : `hace ${dd} días`; };
const daysLeft = e => e ? Math.ceil((new Date(e) - Date.now()) / 86400000) : null;
const store = (k, v) => { try { v == null ? localStorage.removeItem(k) : localStorage.setItem(k, v); } catch {} };
const load = k => { try { return localStorage.getItem(k); } catch { return null; } };
const CLIENT_DOMAIN = 'clientes.tiendawalker.app';
const DEFAULT_URL = location.protocol.startsWith('http') && !/github\.io$/.test(location.hostname)
  ? location.origin + location.pathname.replace(/\/panel\/?$/, '').replace(/\/$/, '')
  : 'https://walker-tienda.supertools.cl';
let BASE = (load('tienda_server') || DEFAULT_URL).replace(/\/+$/, '');
let TOKEN = load('tienda_token');
const rnd = n => crypto.getRandomValues(new Uint32Array(n));
const genDigits = len => { const d = Array.from(rnd(len), x => x % 10); if (!d[0]) d[0] = 1 + rnd(1)[0] % 9; return d.join(''); };
const genPass = () => Array.from(rnd(8), n => 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'[n % 55]).join('');
const waLink = (phone, text) => { const p = (phone || '').replace(/\D/g, ''); return `https://wa.me/${p}?text=${encodeURIComponent(text)}`; };
function toast(t) { const el = $('toast'); el.textContent = t; show('toast'); clearTimeout(toast.t); toast.t = setTimeout(() => show('toast', false), 2600); }
function addDays(from, days) { const b = from && new Date(from) > new Date() ? new Date(from) : new Date(); b.setDate(b.getDate() + days); return b.toISOString(); }

// ================= Servidor =================
async function api(method, path, body) {
  const h = {}; if (TOKEN) h.Authorization = 'Bearer ' + TOKEN;
  let data; if (body !== undefined) { h['Content-Type'] = 'application/json'; data = JSON.stringify(body); }
  let r; try { r = await fetch(BASE + path, { method, headers: h, body: data }); }
  catch { throw new Error('No hay conexión con el servidor'); }
  let j = null; try { j = await r.json(); } catch {}
  if (r.status === 401 && path !== '/api/login') { TOKEN = null; store('tienda_token', null); showLogin('Tu sesión expiró. Entra de nuevo.'); throw new Error('Sesión expirada'); }
  if (!r.ok) throw new Error((j && j.error) || ('Error ' + r.status));
  return j && 'data' in j ? j.data : j;
}
const db = q => api('POST', '/api/admin/db', q);
const rpc = (name, args) => api('POST', '/api/admin/rpc/' + name, args);
function uploadFile(bucket, path, blob, onProg) {
  return new Promise((ok, fail) => {
    const x = new XMLHttpRequest();
    x.open('PUT', BASE + '/api/admin/files/' + bucket + '/' + path);
    x.setRequestHeader('Authorization', 'Bearer ' + TOKEN);
    x.upload.onprogress = e => e.lengthComputable && onProg && onProg(e.loaded / e.total);
    x.onload = () => x.status < 300 ? ok() : fail(new Error(x.status === 413 ? 'El archivo supera el límite de 100 MB' : (JSON.parse(x.responseText || '{}').error || 'Error ' + x.status)));
    x.onerror = () => fail(new Error('Se cortó la subida'));
    x.send(blob);
  });
}
async function uploadIcon(pkg, blob) {
  const ext = ((blob.type || 'image/png').split('/')[1] || 'png').replace('jpeg', 'jpg');
  const path = `${pkg}/${Date.now()}.${ext}`;
  await uploadFile('icons', path, blob);
  return BASE + '/files/icons/' + path.split('/').map(encodeURIComponent).join('/');
}

// ================= Estado =================
let apps = [], users = [], access = [], stats = null, me = null;
const clients = () => users.filter(u => !u.is_admin);
const privateApps = () => apps.filter(a => !a.is_public);
const latest = a => (a.releases || [])[0];
const dl30 = a => (stats && stats.per_app_30[a.id]) || 0;
const dlAll = a => (stats && stats.per_app[a.id]) || 0;
const cname = u => u.display_name || (u.client_number ? 'Cliente ' + u.client_number : u.email);
function status(u) {
  if (!u.expires_at) return { k: 'none', t: 'Sin vencimiento', c: 'blue' };
  const d = daysLeft(u.expires_at);
  if (d <= 0) return { k: 'exp', t: 'Vencido', c: 'red' };
  if (d <= 5) return { k: 'soon', t: d === 1 ? 'Vence mañana' : `Vence en ${d} días`, c: 'amber' };
  return { k: 'ok', t: 'Activo', c: 'green' };
}
const iconHtml = (a, cls = 'ic') => a.icon_url ? `<img class="${cls}" src="${esc(a.icon_url)}" alt="" loading="lazy">` : `<div class="${cls}">${esc((a.name || '?')[0].toUpperCase())}</div>`;

async function loadAll() {
  const [a, u, ac, st] = await Promise.all([
    db({ table: 'apps', op: 'select', embed: ['releases'], order: ['name', true] }),
    db({ table: 'profiles', op: 'select', order: ['created_at', false] }),
    db({ table: 'app_access', op: 'select' }),
    api('GET', '/api/admin/stats'),
  ]);
  apps = a; users = u; access = ac; stats = st;
  renderAll();
}
function renderAll() { renderInicio(); renderApps(); renderClients(); }

// ================= Ingreso =================
function showLogin(msg) { show('app', false); show('login'); $('lErr').textContent = msg || ''; $('lServer').value = BASE; }
async function boot() {
  if (!TOKEN) return showLogin();
  try {
    me = await api('GET', '/api/me');
    if (!me.is_admin) { TOKEN = null; store('tienda_token', null); return showLogin('Esta cuenta no es administradora.'); }
  } catch (e) { if (TOKEN) showLogin(e.message); return; }
  $('who').textContent = me.email;
  show('login', false); show('app');
  try { await loadAll(); } catch (e) { toast(e.message); }
}
$('loginForm').onsubmit = async e => {
  e.preventDefault(); $('lErr').textContent = ''; $('lBtn').disabled = true;
  try {
    const r = await api('POST', '/api/login', { email: $('lEmail').value.trim(), password: $('lPass').value });
    TOKEN = r.token; store('tienda_token', TOKEN); await boot();
  } catch (err) { $('lErr').textContent = err.message; }
  $('lBtn').disabled = false;
};
$('lServerSave').onclick = () => { BASE = $('lServer').value.trim().replace(/\/+$/, ''); store('tienda_server', BASE); toast('Servidor guardado'); };
$('logout').onclick = async () => { try { await api('POST', '/api/logout', {}); } catch {} TOKEN = null; store('tienda_token', null); showLogin(); };

// ================= Pestañas =================
function goTab(t) {
  ['inicio', 'apps', 'clientes'].forEach(x => show('v-' + x, x === t));
  document.querySelectorAll('[data-tab]').forEach(b => b.classList.toggle('on', b.dataset.tab === t));
  store('tienda_tab', t); window.scrollTo(0, 0);
}
document.querySelectorAll('[data-tab]').forEach(b => b.onclick = () => goTab(b.dataset.tab));

// ================= Hoja (ventana) =================
let sheetOnClose = null;
function openSheet(title, html, onClose) {
  $('sheetTitle').textContent = title; $('sheetBody').innerHTML = html; sheetOnClose = onClose || null;
  show('sheetBg'); document.body.style.overflow = 'hidden'; $('sheet').scrollTop = 0;
}
function closeSheet() { show('sheetBg', false); document.body.style.overflow = ''; const f = sheetOnClose; sheetOnClose = null; f && f(); }
$('sheetClose').onclick = closeSheet;
$('sheetBg').onclick = e => { if (e.target === $('sheetBg')) closeSheet(); };
document.addEventListener('keydown', e => { if (e.key === 'Escape' && !$('sheetBg').classList.contains('hidden')) closeSheet(); });
function shareBox(text, phone) {
  return `<pre class="share">${esc(text)}</pre><div class="row">
    <a class="btn wa" href="${waLink(phone, text)}" target="_blank" rel="noopener">Enviar por WhatsApp${phone ? '' : '…'}</a>
    <button class="btn ghost" type="button" data-copy="${esc(text)}">Copiar</button></div>`;
}
document.addEventListener('click', async e => {
  const c = e.target.closest('[data-copy]'); if (!c) return;
  try { await navigator.clipboard.writeText(c.dataset.copy); c.textContent = 'Copiado ✓'; } catch { toast('No se pudo copiar'); }
});

// ================= Inicio =================
function renderInicio() {
  const cl = clients();
  const active = cl.filter(u => status(u).k !== 'exp').length;
  const T = [
    ['green', active, 'Clientes activos', () => { cliFilter = 'act'; goTab('clientes'); renderClients(); }],
    ['amber', stats.expiring, 'Vencen en 5 días', () => { cliFilter = 'soon'; goTab('clientes'); renderClients(); }],
    ['red', stats.expired, 'Vencidos', () => { cliFilter = 'exp'; goTab('clientes'); renderClients(); }],
    ['blue', stats.apps, 'Apps en la tienda', () => goTab('apps')],
    ['', stats.downloads_30, 'Descargas (30 días)', null],
  ];
  $('tiles').innerHTML = T.map(([c, n, l], i) => `<button class="tile ${c}" data-t="${i}"><div class="l">${l}</div><div class="n">${n}</div></button>`).join('');
  $('tiles').querySelectorAll('[data-t]').forEach(b => b.onclick = () => T[b.dataset.t][3] && T[b.dataset.t][3]());

  const due = cl.filter(u => ['exp', 'soon'].includes(status(u).k)).sort((a, b) => new Date(a.expires_at) - new Date(b.expires_at));
  $('dueList').innerHTML = due.length ? due.map(u => { const s = status(u); return `<div class="it">
      <div class="grow"><b>${esc(cname(u))}</b><div class="small"><span class="pill ${s.c}">${s.t}</span> <span class="muted">${fmtDate(u.expires_at)}</span></div></div>
      <button class="btn sm" data-renew="${u.id}">+1 mes</button>
      <a class="btn wa sm" target="_blank" rel="noopener" href="${waLink(u.phone, reminderText(u))}">Avisar</a></div>`; }).join('')
    : '<p class="muted">Nadie vence en los próximos 5 días. 👌</p>';
  $('dueList').querySelectorAll('[data-renew]').forEach(b => b.onclick = async () => { b.disabled = true; await setExpiry([b.dataset.renew], u => addDays(u.expires_at, 30)); });

  const top = apps.map(a => [a, dl30(a)]).filter(x => x[1]).sort((a, b) => b[1] - a[1]).slice(0, 6);
  const max = top.length ? top[0][1] : 1;
  $('topApps').innerHTML = top.length ? top.map(([a, n]) => `<div class="row" style="margin:8px 0;flex-wrap:nowrap">${iconHtml(a)}<div class="grow">
      <div class="row" style="justify-content:space-between;flex-wrap:nowrap"><span style="overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(a.name)}</span><b>${n}</b></div>
      <div class="bar"><i style="width:${Math.max(4, n / max * 100)}%"></i></div></div></div>`).join('')
    : '<p class="muted">Todavía no hay descargas registradas.</p>';

  $('recent').innerHTML = stats.recent.length ? stats.recent.map(r => `<div class="it small">
      <div class="grow"><b>${esc(r.app_name || 'App borrada')}</b><div class="muted">${esc(r.display_name || (r.client_number ? 'Cliente ' + r.client_number : (r.email || 'sin usuario')))}</div></div>
      <span class="muted">${ago(r.at)}</span></div>`).join('') : '<p class="muted">Sin descargas aún.</p>';
}
function reminderText(u) {
  const d = status(u).k === 'exp' ? `venció el ${fmtDate(u.expires_at)}` : `vence el ${fmtDate(u.expires_at)}`;
  return `Hola${u.display_name ? ' ' + u.display_name : ''}! Te recuerdo que tu acceso a Tienda Walker ${d}. ¿Quieres renovarlo?`;
}

// ================= Apps =================
$('appSearch').oninput = renderApps; $('appSort').onchange = renderApps;
function renderApps() {
  const q = $('appSearch').value.trim().toLowerCase(), sort = $('appSort').value;
  let list = apps.filter(a => !q || a.name.toLowerCase().includes(q) || a.package_name.toLowerCase().includes(q));
  if (sort === 'dl') list.sort((a, b) => dlAll(b) - dlAll(a));
  else if (sort === 'new') list.sort((a, b) => ((latest(b) || b).created_at || '').localeCompare((latest(a) || a).created_at || ''));
  $('appsCount').textContent = `(${apps.length})`;
  const noLogo = apps.filter(a => !a.icon_url && (a.releases || []).length);
  show('fixLogos', noLogo.length > 0); $('fixLogos').textContent = `Poner logos que faltan (${noLogo.length})`;
  $('appGrid').innerHTML = list.length ? list.map(a => { const l = latest(a); return `<button class="acard" data-app="${a.id}">${iconHtml(a)}
      <div class="grow"><b>${esc(a.name)}</b><div class="small muted" style="white-space:nowrap;overflow:hidden;text-overflow:ellipsis">${l ? 'v' + esc(l.version_name) : 'sin versiones'} · ${dlAll(a)} descargas</div>
      <div style="margin-top:4px">${a.is_public ? '<span class="pill green">Para todos</span>' : '<span class="pill">Privada</span>'} ${a.icon_url ? '' : '<span class="pill amber">Sin logo</span>'}</div></div></button>`; }).join('')
    : `<div class="empty">${apps.length ? 'Ninguna app coincide con la búsqueda.' : 'Aún no hay apps. Toca “+ Agregar APK”.'}</div>`;
  $('appGrid').querySelectorAll('[data-app]').forEach(b => b.onclick = () => openApp(b.dataset.app));
}

function openApp(id) {
  const a = apps.find(x => x.id === id); if (!a) return;
  const rels = a.releases || [];
  openSheet(a.name, `
    <div class="row" style="flex-wrap:nowrap">${iconHtml(a, 'ic" style="width:72px;height:72px;border-radius:18px;font-size:26px')}
      <div class="grow"><div class="small muted">${esc(a.package_name)}</div><div class="small">${dlAll(a)} descargas en total · ${dl30(a)} en 30 días</div>
      <div class="row" style="margin-top:8px"><button class="btn ghost sm" id="aLogoApk">Sacar logo de la APK</button><button class="btn ghost sm" id="aLogoUp">Subir logo</button></div></div></div>
    <label class="f">Nombre</label><input id="aName" value="${esc(a.name)}">
    <label class="f">Descripción</label><textarea id="aDesc">${esc(a.description || '')}</textarea>
    <div class="checks" style="margin-top:10px"><label><input type="checkbox" id="aPub" ${a.is_public ? 'checked' : ''}> Visible para todos los clientes</label></div>
    <div class="row" style="margin-top:12px"><button class="btn" id="aSave">Guardar cambios</button><span id="aMsg" class="small"></span></div>
    <div class="sec"><div class="row" style="justify-content:space-between"><h3 style="margin:0">Versiones (${rels.length})</h3><button class="btn ghost sm" id="aNewVer">+ Nueva versión</button></div>
      <table class="vt">${rels.map((r, i) => `<tr><td><b>v${esc(r.version_name)}</b> ${i === 0 ? '<span class="pill green">Actual</span>' : ''}<div class="small muted">code ${r.version_code} · ${fmtDate(r.created_at)} ${fmtSize(r.size_bytes) ? '· ' + fmtSize(r.size_bytes) : ''}</div>
        ${r.changelog ? `<div class="small">${esc(r.changelog)}</div>` : ''}</td><td><span class="pill ${r.apk_url ? '' : 'blue'}">${r.apk_url ? 'Enlace' : 'Servidor'}</span></td>
        <td style="text-align:right"><button class="btn danger sm" data-delrel="${r.id}">Borrar</button></td></tr>`).join('') || '<tr><td class="muted">Sin versiones</td></tr>'}</table></div>
    <div class="sec"><button class="btn danger" id="aDel">Eliminar app completa</button>
      <p class="small muted">Borra la app de la tienda. No la desinstala de los equipos de tus clientes.</p></div>`);
  $('aSave').onclick = async () => {
    try {
      await db({ table: 'apps', op: 'update', values: { name: $('aName').value.trim() || a.name, description: $('aDesc').value.trim() || null, is_public: $('aPub').checked }, filters: [['id', a.id]] });
      toast('Guardado ✓'); await loadAll(); openApp(a.id);
    } catch (e) { $('aMsg').innerHTML = `<span class="err">${esc(e.message)}</span>`; }
  };
  $('aLogoUp').onclick = () => { logoTarget = a; $('logoFile').click(); };
  $('aLogoApk').onclick = async e => {
    const b = e.target; b.disabled = true; b.textContent = 'Leyendo APK…';
    try { await iconFromApk(a); toast('Logo actualizado ✓'); await loadAll(); openApp(a.id); }
    catch (err) { b.disabled = false; b.textContent = 'Sacar logo de la APK'; toast(err.message); }
  };
  $('aNewVer').onclick = () => openAdd(a);
  $('sheetBody').querySelectorAll('[data-delrel]').forEach(b => b.onclick = async () => {
    const r = rels.find(x => x.id === b.dataset.delrel);
    if (!confirm(`¿Borrar la versión ${r.version_name}?`)) return;
    try {
      if (r.apk_path) await api('POST', '/api/admin/files-delete', { bucket: 'apks', paths: [r.apk_path] });
      await db({ table: 'releases', op: 'delete', filters: [['id', r.id]] });
      toast('Versión borrada'); await loadAll(); openApp(a.id);
    } catch (e) { toast(e.message); }
  });
  $('aDel').onclick = async () => {
    if (!confirm(`¿Eliminar "${a.name}" y todas sus versiones?`)) return;
    try {
      const paths = rels.map(r => r.apk_path).filter(Boolean);
      if (paths.length) await api('POST', '/api/admin/files-delete', { bucket: 'apks', paths });
      await db({ table: 'apps', op: 'delete', filters: [['id', a.id]] });
      closeSheet(); toast('App eliminada'); await loadAll();
    } catch (e) { toast(e.message); }
  };
}
let logoTarget = null;
$('logoFile').onchange = async () => {
  const f = $('logoFile').files[0]; $('logoFile').value = '';
  if (!f || !logoTarget) return;
  try {
    const icon_url = await uploadIcon(logoTarget.package_name, f);
    await db({ table: 'apps', op: 'update', values: { icon_url }, filters: [['id', logoTarget.id]] });
    toast('Logo actualizado ✓'); await loadAll(); openApp(logoTarget.id);
  } catch (e) { toast(e.message); }
};
async function iconFromApk(a) {
  const r = latest(a); if (!r) throw new Error('La app no tiene versiones');
  let blob;
  if (r.apk_path) {
    const res = await fetch(BASE + '/api/admin/files/apks/' + r.apk_path, { headers: { Authorization: 'Bearer ' + TOKEN } });
    if (!res.ok) throw new Error('No pude leer la APK del servidor'); blob = await res.blob();
  } else {
    try { const res = await fetch(r.apk_url); if (!res.ok) throw 0; blob = await res.blob(); }
    catch { throw new Error('El sitio del enlace no deja leer la APK. Usa “Subir logo”.'); }
  }
  const info = await ApkReader.read(blob);
  if (!info.iconBlob) throw new Error('Esta APK no trae un logo que se pueda leer. Usa “Subir logo”.');
  const icon_url = await uploadIcon(a.package_name, info.iconBlob);
  await db({ table: 'apps', op: 'update', values: { icon_url }, filters: [['id', a.id]] });
}

$('fixLogos').onclick = async () => {
  const list = apps.filter(a => !a.icon_url && (a.releases || []).length), fails = [];
  $('fixLogos').disabled = true;
  for (let i = 0; i < list.length; i++) {
    $('fixLogos').textContent = `Leyendo ${i + 1} de ${list.length}…`;
    try { await iconFromApk(list[i]); } catch { fails.push(list[i].name); }
  }
  $('fixLogos').disabled = false; await loadAll();
  toast(fails.length ? `Sin logo: ${fails.join(', ')}` : '✓ Logos listos');
};

// ---------- Agregar APK ----------
$('addApk').onclick = () => openAdd(null);
function directUrl(u) {
  u = u.trim();
  const m = u.match(/drive\.google\.com\/(?:file\/d\/|open\?id=|uc\?.*id=)([\w-]+)/);
  if (m) return `https://drive.usercontent.google.com/download?id=${m[1]}&export=download&confirm=t`;
  if (/dropbox\.com/.test(u)) return /[?&]dl=\d/.test(u) ? u.replace(/([?&])dl=\d/, '$1dl=1') : u + (u.includes('?') ? '&' : '?') + 'dl=1';
  return u;
}
function openAdd(forApp) {
  let file = null, icon = null, urlSize = null;
  openSheet(forApp ? `Nueva versión de ${forApp.name}` : 'Agregar APK', `
    <div class="checks"><label><input type="radio" name="mode" value="up" checked> Subir la APK al servidor</label>
      <label><input type="radio" name="mode" value="link"> Enlace directo</label></div>
    <div id="upBox"><label class="f">Archivo APK (máximo 100 MB)</label><input id="fFile" type="file" accept=".apk,application/vnd.android.package-archive"></div>
    <div id="linkBox" class="hidden"><label class="f">Enlace de descarga directa</label>
      <div class="row" style="flex-wrap:nowrap"><input id="fUrl" type="url" placeholder="https://…/app.apk"><button class="btn ghost" id="fRead" type="button">Leer</button></div>
      <p class="small muted">Si el sitio no deja leerla, elige la misma APK desde tu equipo (solo se lee, no se sube):</p>
      <input id="fFile2" type="file" accept=".apk,application/vnd.android.package-archive"></div>
    <div id="fInfo" class="hidden">
      <div class="det" id="fDet"></div>
      <div class="row" style="align-items:flex-start">
        <div class="grow"><label class="f">Paquete</label><input id="fPkg"></div>
        <div style="width:120px"><label class="f">Versión</label><input id="fVer"></div>
        <div style="width:120px"><label class="f">versionCode</label><input id="fCode" type="number"></div></div>
      <div id="fNew" class="hidden">
        <p class="small muted" style="margin:14px 0 0">App nueva en la tienda:</p>
        <label class="f">Nombre</label><input id="fName">
        <label class="f">Descripción</label><textarea id="fDesc"></textarea>
        <label class="f">Logo (opcional: se saca solo de la APK)</label><input id="fIcon" type="file" accept="image/*">
        <div class="checks" style="margin-top:10px"><label><input type="checkbox" id="fPub"> Visible para todos los clientes</label></div>
      </div>
      <label class="f">Novedades de esta versión (opcional)</label><textarea id="fLog"></textarea>
      <button class="btn" id="fGo" style="width:100%;margin-top:14px">Publicar</button>
      <div class="prog hidden" id="fProg"><i></i></div><div id="fMsg"></div>
    </div>`);
  const mode = () => document.querySelector('input[name=mode]:checked').value;
  document.querySelectorAll('input[name=mode]').forEach(r => r.onchange = () => { show('upBox', mode() === 'up'); show('linkBox', mode() === 'link'); });
  const newApp = () => !apps.some(x => x.package_name === $('fPkg').value.trim());
  const refreshNew = () => show('fNew', newApp() && $('fPkg').value.trim() !== '');
  async function process(blob, label) {
    show('fInfo'); $('fDet').textContent = 'Leyendo la APK…'; icon = null;
    let info = {};
    try {
      info = await ApkReader.read(blob); icon = info.iconBlob;
      $('fDet').innerHTML = (icon ? `<img src="${URL.createObjectURL(icon)}" alt="">` : '') +
        `<div><b>${esc(info.label || info.package)}</b><div class="small muted">${esc(info.package)} · v${esc(info.versionName)} (code ${esc(info.versionCode)}) ${label ? '· ' + label : ''}</div>
        ${icon ? '' : '<div class="small" style="color:#ffc65c">No pude sacar el logo: puedes elegir una imagen.</div>'}</div>`;
    } catch (e) { $('fDet').textContent = 'No pude leer la APK (' + e.message + '). Completa los datos a mano.'; }
    $('fPkg').value = info.package || (forApp ? forApp.package_name : '');
    $('fVer').value = info.versionName || ''; $('fCode').value = info.versionCode ?? '';
    if (info.label && !$('fName').value) $('fName').value = info.label;
    if (forApp && info.package && info.package !== forApp.package_name)
      $('fDet').innerHTML += `<div class="err">Ojo: esta APK es de otro paquete (${esc(info.package)}).</div>`;
    refreshNew();
  }
  $('fPkg').oninput = refreshNew;
  $('fFile').onchange = () => { file = $('fFile').files[0] || null; if (file) process(file, fmtSize(file.size)); };
  $('fFile2').onchange = () => { file = $('fFile2').files[0] || null; if (file) process(file, fmtSize(file.size)); };
  $('fRead').onclick = async () => {
    const url = directUrl($('fUrl').value); if (!/^https?:\/\//.test(url)) return toast('Pega un enlace que empiece con https://');
    $('fUrl').value = url; show('fInfo'); $('fDet').textContent = 'Descargando para leer los datos…';
    try { const r = await fetch(url); if (!r.ok) throw 0; const b = await r.blob(); urlSize = b.size; process(b, fmtSize(b.size)); }
    catch { $('fDet').innerHTML = 'Este sitio no deja leer la APK desde el panel. Elige la misma APK desde tu equipo o completa los datos a mano.'; if (forApp) $('fPkg').value = forApp.package_name; refreshNew(); }
  };
  $('fGo').onclick = async () => {
    const msg = $('fMsg'); msg.innerHTML = '';
    const link = mode() === 'link', pkg = $('fPkg').value.trim(), ver = $('fVer').value.trim(), code = parseInt($('fCode').value, 10);
    const url = link ? directUrl($('fUrl').value) : null;
    if (link && !/^https?:\/\//.test(url || '')) return msg.innerHTML = '<div class="err">Pega el enlace de descarga</div>';
    if (!link && !file) return msg.innerHTML = '<div class="err">Elige la APK</div>';
    if (!/^[a-zA-Z][\w]*(\.[a-zA-Z][\w]*)+$/.test(pkg)) return msg.innerHTML = '<div class="err">Paquete inválido (ej: com.empresa.app)</div>';
    if (!ver || !Number.isInteger(code)) return msg.innerHTML = '<div class="err">Falta la versión o el versionCode</div>';
    let app = apps.find(x => x.package_name === pkg);
    if (app && (app.releases || []).some(r => r.version_code === code)) return msg.innerHTML = `<div class="err">Ya existe la versión con code ${code}. Sube una con versionCode mayor.</div>`;
    const btn = $('fGo'); btn.disabled = true;
    const say = t => msg.innerHTML = `<div class="small muted" style="margin-top:8px">${esc(t)}</div>`;
    try {
      if (!app) {
        const name = $('fName').value.trim(); if (!name) throw new Error('Escribe el nombre de la app');
        let icon_url = null; const ic = $('fIcon').files[0] || icon;
        if (ic) { say('Subiendo logo…'); icon_url = await uploadIcon(pkg, ic); }
        app = (await db({ table: 'apps', op: 'insert', values: { package_name: pkg, name, description: $('fDesc').value.trim() || null, icon_url, is_public: $('fPub').checked } }))[0];
      } else if (!app.icon_url && icon) {
        await db({ table: 'apps', op: 'update', values: { icon_url: await uploadIcon(pkg, icon) }, filters: [['id', app.id]] });
      }
      let apk_path = null;
      if (!link) {
        apk_path = `${pkg}/${code}.apk`; show('fProg');
        await uploadFile('apks', apk_path, file, p => { $('fProg').firstElementChild.style.width = (p * 100).toFixed(0) + '%'; say(`Subiendo APK… ${(p * 100).toFixed(0)}%`); });
      }
      await db({ table: 'releases', op: 'insert', values: { app_id: app.id, version_code: code, version_name: ver, apk_path, apk_url: url,
        size_bytes: file ? file.size : urlSize, changelog: $('fLog').value.trim() || null } });
      closeSheet(); toast(`✓ Publicada ${app.name} v${ver}`); await loadAll();
    } catch (e) { btn.disabled = false; show('fProg', false); msg.innerHTML = `<div class="err">${esc(e.message)}</div>`; }
  };
}

// ================= Clientes =================
let cliFilter = 'all'; const selected = new Set();
$('cliSearch').oninput = renderClients;
function renderClients() {
  const cl = clients(), q = $('cliSearch').value.trim().toLowerCase();
  const F = [['all', 'Todos', () => true], ['act', 'Activos', u => status(u).k !== 'exp'], ['soon', 'Por vencer', u => status(u).k === 'soon'],
             ['exp', 'Vencidos', u => status(u).k === 'exp'], ['none', 'Sin vencimiento', u => status(u).k === 'none']];
  $('chips').innerHTML = F.map(([k, l, f]) => `<button class="chip ${cliFilter === k ? 'on' : ''}" data-f="${k}">${l} (${cl.filter(f).length})</button>`).join('');
  $('chips').querySelectorAll('[data-f]').forEach(b => b.onclick = () => { cliFilter = b.dataset.f; renderClients(); });
  const fn = F.find(x => x[0] === cliFilter)[2];
  const list = cl.filter(fn).filter(u => !q || [u.display_name, u.client_number, u.email, u.phone].some(v => (v || '').toLowerCase().includes(q)));
  $('cliCount').textContent = `(${cl.length})`;
  const seen = (stats && stats.last_seen) || {};
  $('cliList').innerHTML = list.length ? list.map(u => { const s = status(u); return `<div class="crow">
      <input type="checkbox" data-sel="${u.id}" ${selected.has(u.id) ? 'checked' : ''} aria-label="Seleccionar">
      <div class="main" data-open="${u.id}"><b>${esc(cname(u))}</b>
        <div class="small muted">${u.client_number ? 'N° ' + esc(u.client_number) : esc(u.email)}${u.phone ? ' · ' + esc(u.phone) : ''} · Último ingreso: ${ago(seen[u.id])}</div></div>
      <div class="right" data-open="${u.id}"><span class="pill ${s.c}">${s.t}</span><div class="small muted">${fmtDate(u.expires_at)}</div></div></div>`; }).join('')
    : `<div class="empty">${cl.length ? 'Nadie coincide con el filtro.' : 'Aún no tienes clientes. Toca “+ Nuevo cliente”.'}</div>`;
  $('cliList').querySelectorAll('[data-open]').forEach(el => el.onclick = () => openClient(el.dataset.open));
  $('cliList').querySelectorAll('[data-sel]').forEach(el => el.onchange = () => { el.checked ? selected.add(el.dataset.sel) : selected.delete(el.dataset.sel); renderBulk(); });
  renderBulk();
}
function renderBulk() {
  for (const id of [...selected]) if (!users.some(u => u.id === id)) selected.delete(id);
  show('bulk', selected.size > 0); $('bulkN').textContent = `${selected.size} seleccionado${selected.size === 1 ? '' : 's'}`;
}
$('bulk').onclick = async e => {
  const b = e.target.closest('[data-bulk]'); if (!b) return;
  const k = b.dataset.bulk, ids = [...selected];
  if (k === 'none') { selected.clear(); return renderClients(); }
  if (k === 'susp' && !confirm(`¿Suspender a ${ids.length} cliente(s)?`)) return;
  await setExpiry(ids, u => k === 'susp' ? new Date().toISOString() : addDays(u.expires_at, parseInt(k, 10)));
  selected.clear(); renderClients();
};
async function setExpiry(ids, fn) {
  try {
    for (const id of ids) { const u = users.find(x => x.id === id); await db({ table: 'profiles', op: 'update', values: { expires_at: fn(u) }, filters: [['id', id]] }); }
    toast(ids.length > 1 ? `✓ ${ids.length} clientes actualizados` : '✓ Actualizado'); await loadAll();
  } catch (e) { toast(e.message); }
}
const toDateInput = iso => { if (!iso) return ''; const d = new Date(iso); return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`; };

function openClient(id) {
  const u = users.find(x => x.id === id); if (!u) return;
  const s = status(u), seen = (stats.last_seen || {})[u.id];
  const has = a => access.some(x => x.user_id === u.id && x.app_id === a);
  openSheet(cname(u), `
    <div class="small muted">${u.client_number ? 'Número de cliente: <b style="color:var(--ink)">' + esc(u.client_number) + '</b>' : esc(u.email)} · Último ingreso: ${ago(seen)}</div>
    <div style="margin-top:8px"><span class="pill ${s.c}">${s.t}</span> <span class="small muted">${u.expires_at ? fmtDate(u.expires_at) : ''}</span></div>
    <label class="f">Nombre</label><input id="cName" value="${esc(u.display_name || '')}" placeholder="Nombre del cliente">
    <label class="f">Teléfono (WhatsApp)</label><input id="cPhone" type="tel" value="${esc(u.phone || '')}" placeholder="+56 9 1234 5678">
    <button class="btn" id="cSave" style="margin-top:12px">Guardar</button>
    <div class="sec"><h3>Vencimiento</h3>
      <div class="row"><button class="btn sm" data-add="30">+1 mes</button><button class="btn sm" data-add="90">+3 meses</button><button class="btn sm" data-add="180">+6 meses</button><button class="btn sm" data-add="365">+1 año</button></div>
      <div class="row" style="margin-top:10px;flex-wrap:nowrap"><input id="cDate" type="date" value="${toDateInput(u.expires_at)}"><button class="btn ghost" id="cDateSave">Fijar fecha</button></div>
      <div class="row" style="margin-top:10px"><button class="btn ghost sm" id="cNoExp">Sin vencimiento</button><button class="btn ghost sm" id="cSusp">Suspender ahora</button>
        ${u.expires_at ? `<a class="btn wa sm" target="_blank" rel="noopener" href="${waLink(u.phone, reminderText(u))}">Avisar vencimiento</a>` : ''}</div></div>
    <div class="sec"><h3>Apps que puede ver</h3>
      ${privateApps().length ? `<div class="checks" id="cApps">${privateApps().map(a => `<label><input type="checkbox" value="${a.id}" ${has(a.id) ? 'checked' : ''}> ${esc(a.name)}</label>`).join('')}</div>` : ''}
      <p class="small muted">${apps.filter(a => a.is_public).length} app(s) “para todos” las ve sin asignarlas.</p></div>
    <div class="sec"><h3>Acceso</h3><button class="btn ghost" id="cPass">${u.client_number ? 'Generar PIN nuevo' : 'Cambiar contraseña'}</button><div id="cShare"></div></div>
    <div class="sec"><button class="btn danger" id="cDel">Eliminar cliente</button></div>`, () => renderClients());
  const reopen = async () => { await loadAll(); openClient(id); };
  $('cSave').onclick = async () => {
    try { await db({ table: 'profiles', op: 'update', values: { display_name: $('cName').value.trim() || null, phone: $('cPhone').value.trim() || null }, filters: [['id', id]] }); toast('Guardado ✓'); await reopen(); }
    catch (e) { toast(e.message); }
  };
  $('sheetBody').querySelectorAll('[data-add]').forEach(b => b.onclick = async () => { await setExpiry([id], x => addDays(x.expires_at, parseInt(b.dataset.add, 10))); openClient(id); });
  $('cDateSave').onclick = async () => { const v = $('cDate').value; if (!v) return toast('Elige una fecha'); const d = new Date(v + 'T23:59:00'); await setExpiry([id], () => d.toISOString()); openClient(id); };
  $('cNoExp').onclick = async () => { await setExpiry([id], () => null); openClient(id); };
  $('cSusp').onclick = async () => { if (!confirm('¿Suspender ahora? Dejará de ver las apps.')) return; await setExpiry([id], () => new Date().toISOString()); openClient(id); };
  const ca = $('cApps');
  if (ca) ca.onchange = async e => {
    const t = e.target, row = { user_id: id, app_id: t.value }; t.disabled = true;
    try { await db(t.checked ? { table: 'app_access', op: 'insert', values: row } : { table: 'app_access', op: 'delete', filters: [['user_id', id], ['app_id', t.value]] });
      access = t.checked ? [...access, row] : access.filter(x => !(x.user_id === id && x.app_id === t.value)); }
    catch (err) { t.checked = !t.checked; toast(err.message); }
    t.disabled = false;
  };
  $('cPass').onclick = async () => {
    const pin = !!u.client_number, val = pin ? genDigits(6) : genPass();
    if (!confirm(pin ? '¿Generar un PIN nuevo? El anterior dejará de funcionar.' : '¿Generar una contraseña nueva?')) return;
    try {
      await rpc('cambiar_clave_cliente', { p_user: id, p_password: val });
      const text = pin ? `Tus nuevos datos de Tienda Walker:\nNúmero de cliente: ${u.client_number}\nPIN: ${val}` : `Tu nueva contraseña de Tienda Walker es: ${val}`;
      $('cShare').innerHTML = shareBox(text, $('cPhone').value);
    } catch (e) { toast(e.message); }
  };
  $('cDel').onclick = async () => {
    if (!confirm(`¿Eliminar a ${cname(u)}? Ya no podrá entrar.`)) return;
    try { await rpc('eliminar_cliente', { p_user: id }); closeSheet(); toast('Cliente eliminado'); await loadAll(); } catch (e) { toast(e.message); }
  };
}

// ---------- Nuevo cliente ----------
$('newClient').onclick = () => {
  openSheet('Nuevo cliente', `
    <div class="checks"><label><input type="radio" name="cm" value="pin" checked> Número y PIN <span class="muted">(fácil en TV)</span></label>
      <label><input type="radio" name="cm" value="mail"> Correo y contraseña</label></div>
    <label class="f">Nombre</label><input id="nName" placeholder="Ej: Juan Pérez">
    <label class="f">Teléfono (WhatsApp, opcional)</label><input id="nPhone" type="tel" placeholder="+56 9 1234 5678">
    <div id="nPinBox" class="row" style="align-items:flex-end">
      <div class="grow"><label class="f">Número de cliente</label><input id="nNum" inputmode="numeric"></div>
      <div class="grow"><label class="f">PIN</label><input id="nPin" inputmode="numeric"></div>
      <button class="btn ghost" id="nRegen" type="button" title="Generar otros">↻</button></div>
    <div id="nMailBox" class="hidden"><label class="f">Correo</label><input id="nEmail" type="email">
      <label class="f">Contraseña</label><input id="nPass"></div>
    <label class="f">Duración</label>
    <select id="nDays"><option value="30">1 mes</option><option value="90">3 meses</option><option value="180">6 meses</option><option value="365">1 año</option><option value="0">Sin vencimiento</option></select>
    ${privateApps().length ? `<label class="f">Apps que podrá ver</label><div class="checks" id="nApps">${privateApps().map(a => `<label><input type="checkbox" value="${a.id}"> ${esc(a.name)}</label>`).join('')}</div>` : ''}
    <button class="btn" id="nGo" style="width:100%;margin-top:16px">Crear cliente</button><div id="nMsg"></div>`);
  const regen = () => { $('nNum').value = genDigits(8); $('nPin').value = genDigits(6); $('nPass').value = genPass(); };
  regen(); $('nRegen').onclick = regen;
  const cm = () => document.querySelector('input[name=cm]:checked').value;
  document.querySelectorAll('input[name=cm]').forEach(r => r.onchange = () => { show('nPinBox', cm() === 'pin'); show('nMailBox', cm() === 'mail'); });
  $('nGo').onclick = async () => {
    const pin = cm() === 'pin', name = $('nName').value.trim(), phone = $('nPhone').value.trim();
    const num = $('nNum').value.replace(/\D/g, ''), p = $('nPin').value.replace(/\D/g, '');
    const email = pin ? `${num}@${CLIENT_DOMAIN}` : $('nEmail').value.trim().toLowerCase(), pass = pin ? p : $('nPass').value.trim();
    const days = parseInt($('nDays').value, 10), expires_at = days > 0 ? addDays(null, days) : null;
    const appIds = [...document.querySelectorAll('#nApps input:checked')].map(i => i.value);
    if (pin && (num.length < 4 || p.length < 6)) return $('nMsg').innerHTML = '<div class="err">El número necesita al menos 4 dígitos y el PIN 6.</div>';
    if (!pin && !email) return $('nMsg').innerHTML = '<div class="err">Escribe el correo</div>';
    $('nGo').disabled = true;
    try {
      const uid = await rpc('crear_cliente', { p_email: email, p_password: pass, p_apps: appIds });
      await db({ table: 'profiles', op: 'update', values: { display_name: name || null, client_number: pin ? num : null, phone: phone || null, expires_at }, filters: [['id', uid]] });
      const lines = [`Hola${name ? ' ' + name : ''}! Estos son tus datos para entrar a Tienda Walker:`];
      lines.push(...(pin ? [`Número de cliente: ${num}`, `PIN: ${pin ? p : ''}`] : [`Correo: ${email}`, `Contraseña: ${pass}`]));
      lines.push(expires_at ? `Válido hasta: ${fmtDate(expires_at)}` : 'Sin fecha de vencimiento');
      await loadAll();
      openSheet('✓ Cliente creado', shareBox(lines.join('\n'), phone) + '<button class="btn ghost" id="nAnother" style="margin-top:14px">Crear otro</button>');
      $('nAnother').onclick = () => $('newClient').click();
    } catch (e) { $('nGo').disabled = false; $('nMsg').innerHTML = `<div class="err">${esc(e.message)}</div>`; }
  };
};

goTab(load('tienda_tab') || 'inicio');
boot();
}
</script>
</body>
</html>
TIENDA_FIN_ARCHIVO

cat > /etc/systemd/system/tienda.service <<'TIENDA_FIN_ARCHIVO'
[Unit]
Description=Tienda Walker
After=network.target

[Service]
Environment=TIENDA_URL=https://walker-tienda.supertools.cl
Environment=TIENDA_PORT=5400
Environment=TIENDA_HOST=0.0.0.0
ExecStart=/usr/bin/python3 /opt/tienda/server.py
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
TIENDA_FIN_ARCHIVO

systemctl daemon-reload
systemctl enable tienda >/dev/null 2>&1
systemctl restart tienda
echo "✓ Servicio tienda iniciado"

CONF=/etc/nginx/sites-enabled/default
if grep -q "location /tienda/" "$CONF"; then
  echo "✓ Nginx ya tenía la ruta /tienda/"
else
  cp "$CONF" /root/nginx-default-antes-de-tienda.bak
  python3 - "$CONF" <<'TIENDA_FIN_ARCHIVO'
import sys
p = sys.argv[1]
s = open(p).read()
block = """    location /tienda/ {
        proxy_pass http://127.0.0.1:5400/;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        client_max_body_size 500m;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_read_timeout 900s;
        proxy_send_timeout 900s;
    }

"""
i = s.find("location / {")
if i < 0:
    sys.exit("No encontré 'location / {' en " + p)
start = s.rfind("\n", 0, i) + 1
open(p, "w").write(s[:start] + block + s[start:])
TIENDA_FIN_ARCHIVO
  if nginx -t >/dev/null 2>&1; then
    systemctl reload nginx
    echo "✓ Nginx: ruta /tienda/ agregada (respaldo en /root/nginx-default-antes-de-tienda.bak)"
  else
    cp /root/nginx-default-antes-de-tienda.bak "$CONF"
    echo "✗ Nginx dio error: dejé su configuración como estaba"
    exit 1
  fi
fi

sleep 2
echo -n "Prueba local:   "; curl -s -m 5 http://127.0.0.1:5400/api/ping; echo
echo -n "Prueba pública: "; curl -s -m 10 https://walker-tienda.supertools.cl/api/ping; echo
echo "== Listo =="
