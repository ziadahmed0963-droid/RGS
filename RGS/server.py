"""RGS TOWER backend: SQLite persistence and signed admin sessions."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import time
from http import HTTPStatus
from http.cookies import SimpleCookie
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

ROOT = Path(__file__).resolve().parent
DEFAULT_DB_PATH = "/tmp/rgs.sqlite3" if os.environ.get("VERCEL") else ROOT / "rgs.sqlite3"
DB_PATH = Path(os.environ.get("RGS_DB_PATH", DEFAULT_DB_PATH))
SESSION_SECRET = os.environ.get("RGS_SESSION_SECRET")
if not SESSION_SECRET:
    SESSION_SECRET = secrets.token_urlsafe(32)
    print("RGS_SESSION_SECRET was not set; sessions reset when the server restarts.")

DEFAULT_PRODUCTS = [
    ("p1", "قميص كلاسيك أبيض", "shirts", 480, ["S", "M", "L", "XL"]),
    ("p2", "قميص كارّو صيفي", "shirts", 520, ["M", "L", "XL", "XXL"]),
    ("p3", "قميص أكسفورد أزرق", "shirts", 560, ["S", "M", "L", "XL"]),
    ("p4", "تيشيرت بيسك أسود", "tshirts", 260, ["S", "M", "L", "XL", "XXL"]),
    ("p5", "تيشيرت طباعة تاور", "tshirts", 310, ["M", "L", "XL"]),
    ("p6", "بنطلون تشينو بيج", "pants", 620, ["30", "32", "34", "36"]),
    ("p7", "بنطلون جينز سليم", "pants", 680, ["30", "32", "34", "36", "38"]),
    ("p8", "بدلة رياضي فل زيب", "tracksuits", 950, ["M", "L", "XL", "XXL"]),
]
DEFAULT_ZONES = [("z1", "القاهرة", 60), ("z2", "الجيزة", 60), ("z3", "الإسكندرية", 75), ("z4", "باقي المحافظات", 90)]


def db_connection() -> sqlite3.Connection:
    connection = sqlite3.connect(DB_PATH)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    return connection


def password_hash(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 240_000)
    return f"pbkdf2_sha256$240000${salt.hex()}${digest.hex()}"


def password_matches(password: str, stored: str) -> bool:
    try:
        algorithm, rounds, salt_hex, digest_hex = stored.split("$")
        if algorithm != "pbkdf2_sha256":
            return False
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), int(rounds))
        return hmac.compare_digest(digest.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def initialize_database() -> None:
    with db_connection() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS admin_users (username TEXT PRIMARY KEY, password_hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS products (id TEXT PRIMARY KEY, name TEXT NOT NULL, category TEXT NOT NULL, price INTEGER NOT NULL, sizes TEXT NOT NULL, stock TEXT NOT NULL, image TEXT NOT NULL DEFAULT '');
            CREATE TABLE IF NOT EXISTS zones (id TEXT PRIMARY KEY, name TEXT NOT NULL, fee INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS orders (id TEXT PRIMARY KEY, reference TEXT UNIQUE NOT NULL, payload TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, username TEXT NOT NULL, expires_at INTEGER NOT NULL);
            """
        )
        if not db.execute("SELECT 1 FROM admin_users LIMIT 1").fetchone():
            password = os.environ.get("RGS_ADMIN_PASSWORD")
            if not password or len(password) < 12:
                password = secrets.token_urlsafe(12)
                print(f"Initial admin password (save it securely): {password}")
            db.execute("INSERT INTO admin_users VALUES (?, ?)", ("admin", password_hash(password)))
        if not db.execute("SELECT 1 FROM products LIMIT 1").fetchone():
            for product_id, name, category, price, sizes in DEFAULT_PRODUCTS:
                stock = {size: 5 for size in sizes}
                db.execute("INSERT INTO products VALUES (?, ?, ?, ?, ?, ?, ?)", (product_id, name, category, price, json.dumps(sizes), json.dumps(stock), ""))
        if not db.execute("SELECT 1 FROM zones LIMIT 1").fetchone():
            db.executemany("INSERT INTO zones VALUES (?, ?, ?)", DEFAULT_ZONES)


def json_response(handler: BaseHTTPRequestHandler, payload: object, status: int = 200) -> None:
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    handler.send_response(status)
    handler.send_header("Content-Type", "application/json; charset=utf-8")
    handler.send_header("Content-Length", str(len(body)))
    handler.send_header("Cache-Control", "no-store")
    handler.end_headers()
    handler.wfile.write(body)


class RGSHandler(BaseHTTPRequestHandler):
    server_version = "RGSTower/1.0"
    login_attempts: dict[str, list[float]] = {}

    def log_message(self, format: str, *args: object) -> None:
        return

    def read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        if length > 1_000_000:
            raise ValueError("request too large")
        return json.loads(self.rfile.read(length) or b"{}")

    def session_user(self) -> str | None:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        raw = cookie.get("rgs_session")
        if not raw:
            return None
        token_hash = hashlib.sha256(raw.value.encode()).hexdigest()
        with db_connection() as db:
            row = db.execute("SELECT username FROM sessions WHERE token_hash = ? AND expires_at > ?", (token_hash, int(time.time()))).fetchone()
        return row["username"] if row else None

    def require_admin(self) -> bool:
        if self.session_user():
            return True
        json_response(self, {"error": "تسجيل الدخول مطلوب"}, HTTPStatus.UNAUTHORIZED)
        return False

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/api/products":
            with db_connection() as db:
                rows = db.execute("SELECT * FROM products ORDER BY id").fetchall()
            json_response(self, [{**dict(row), "sizes": json.loads(row["sizes"]), "stock": json.loads(row["stock"])} for row in rows])
        elif path == "/api/zones":
            with db_connection() as db:
                json_response(self, [dict(row) for row in db.execute("SELECT * FROM zones ORDER BY id")])
        elif path == "/api/orders":
            if self.require_admin():
                with db_connection() as db:
                    json_response(self, [json.loads(row["payload"]) for row in db.execute("SELECT payload FROM orders ORDER BY created_at DESC")])
        elif path.startswith("/api/orders/"):
            reference = path.rsplit("/", 1)[-1].upper()
            with db_connection() as db:
                row = db.execute("SELECT reference, status, payload FROM orders WHERE reference = ?", (reference,)).fetchone()
            if not row:
                json_response(self, {"error": "الطلب غير موجود"}, HTTPStatus.NOT_FOUND)
            else:
                payload = json.loads(row["payload"])
                json_response(self, {"reference": row["reference"], "status": row["status"], "total": payload.get("total")})
        elif path == "/api/health":
            json_response(self, {"ok": True})
        else:
            self.serve_static(path)

    def serve_static(self, path: str) -> None:
        requested = (ROOT / ("rgs-tower.html" if path in ("", "/") else path.lstrip("/"))).resolve()
        if ROOT not in requested.parents or not requested.is_file():
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        body = requested.read_bytes()
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            data = self.read_json()
        except (ValueError, json.JSONDecodeError):
            json_response(self, {"error": "بيانات غير صحيحة"}, HTTPStatus.BAD_REQUEST)
            return
        if path == "/api/login":
            self.login(data)
        elif path == "/api/orders":
            self.create_order(data)
        elif path == "/api/logout":
            self.logout()
        else:
            json_response(self, {"error": "المسار غير موجود"}, HTTPStatus.NOT_FOUND)

    def do_PUT(self) -> None:
        path = urlparse(self.path).path
        if not self.require_admin():
            return
        try:
            data = self.read_json()
        except (ValueError, json.JSONDecodeError):
            json_response(self, {"error": "بيانات غير صحيحة"}, HTTPStatus.BAD_REQUEST)
            return
        with db_connection() as db:
            if path == "/api/products" and isinstance(data, list):
                ids = [product["id"] for product in data]
                db.execute("DELETE FROM products" + (" WHERE id NOT IN (" + ",".join("?" for _ in ids) + ")" if ids else ""), ids)
                for product in data:
                    sizes = product.get("sizes", [])
                    stock = {str(size): max(0, int(product.get("stock", {}).get(str(size), 0))) for size in sizes}
                    db.execute("INSERT OR REPLACE INTO products VALUES (?, ?, ?, ?, ?, ?, ?)", (product["id"], str(product["name"]), str(product["category"]), int(product["price"]), json.dumps(sizes), json.dumps(stock), str(product.get("image", ""))))
                json_response(self, {"ok": True})
            elif path == "/api/zones" and isinstance(data, list):
                ids = [zone["id"] for zone in data]
                db.execute("DELETE FROM zones" + (" WHERE id NOT IN (" + ",".join("?" for _ in ids) + ")" if ids else ""), ids)
                for zone in data:
                    db.execute("INSERT OR REPLACE INTO zones VALUES (?, ?, ?)", (zone["id"], str(zone["name"]), int(zone["fee"])))
                json_response(self, {"ok": True})
            elif path.startswith("/api/orders/"):
                order_id = path.rsplit("/", 1)[-1]
                status = str(data.get("status", ""))
                if status not in ("جديد", "تم التأكيد", "تم التوصيل"):
                    json_response(self, {"error": "حالة غير صحيحة"}, HTTPStatus.BAD_REQUEST)
                    return
                row = db.execute("SELECT payload FROM orders WHERE id = ?", (order_id,)).fetchone()
                if not row:
                    json_response(self, {"error": "الطلب غير موجود"}, HTTPStatus.NOT_FOUND)
                    return
                payload = json.loads(row["payload"])
                payload["status"] = status
                db.execute("UPDATE orders SET status = ?, payload = ? WHERE id = ?", (status, json.dumps(payload, ensure_ascii=False), order_id))
                json_response(self, payload)
            else:
                json_response(self, {"error": "المسار غير موجود"}, HTTPStatus.NOT_FOUND)

    def login(self, data: dict) -> None:
        client = self.client_address[0]
        now = time.time()
        recent = [stamp for stamp in self.login_attempts.get(client, []) if now - stamp < 900]
        if len(recent) >= 5:
            json_response(self, {"error": "محاولات كثيرة، حاول بعد قليل"}, HTTPStatus.TOO_MANY_REQUESTS)
            return
        username, password = str(data.get("username", "")), str(data.get("password", ""))
        with db_connection() as db:
            row = db.execute("SELECT password_hash FROM admin_users WHERE username = ?", (username,)).fetchone()
        if not row or not password_matches(password, row["password_hash"]):
            recent.append(now)
            self.login_attempts[client] = recent
            json_response(self, {"error": "بيانات الدخول غير صحيحة"}, HTTPStatus.UNAUTHORIZED)
            return
        self.login_attempts.pop(client, None)
        token = secrets.token_urlsafe(32)
        with db_connection() as db:
            db.execute("INSERT INTO sessions VALUES (?, ?, ?)", (hashlib.sha256(token.encode()).hexdigest(), username, int(time.time()) + 8 * 3600))
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Set-Cookie", f"rgs_session={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800")
        self.end_headers()
        self.wfile.write(b'{"ok":true}')

    def logout(self) -> None:
        cookie = SimpleCookie(self.headers.get("Cookie", ""))
        raw = cookie.get("rgs_session")
        if raw:
            with db_connection() as db:
                db.execute("DELETE FROM sessions WHERE token_hash = ?", (hashlib.sha256(raw.value.encode()).hexdigest(),))
        self.send_response(HTTPStatus.OK)
        self.send_header("Set-Cookie", "rgs_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
        self.end_headers()

    def create_order(self, data: dict) -> None:
        required = ("items", "customerName", "phone", "address", "zoneId")
        if any(not data.get(key) for key in required) or not isinstance(data.get("items"), list) or not data["items"]:
            json_response(self, {"error": "بيانات الطلب ناقصة"}, HTTPStatus.BAD_REQUEST)
            return
        if not re.fullmatch(r"01\d{9}", str(data["phone"]).replace(" ", "")):
            json_response(self, {"error": "رقم الهاتف غير صحيح"}, HTTPStatus.BAD_REQUEST)
            return
        reference = "RGS-" + secrets.token_hex(4).upper()
        order_id = "ord_" + secrets.token_hex(8)
        created_at = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        with db_connection() as db:
            db.execute("BEGIN IMMEDIATE")
            updates = []
            normalized_items = []
            subtotal = 0
            for item in data["items"]:
                product_id = item.get("productId")
                row = db.execute("SELECT name, category, price, stock FROM products WHERE id = ?", (product_id,)).fetchone()
                if not row:
                    json_response(self, {"error": "منتج غير موجود"}, HTTPStatus.BAD_REQUEST)
                    return
                stock = json.loads(row["stock"])
                size, quantity = str(item.get("size")), int(item.get("qty", 0))
                if quantity < 1 or stock.get(size, 0) < quantity:
                    json_response(self, {"error": "الكمية المطلوبة غير متاحة"}, HTTPStatus.CONFLICT)
                    return
                stock[size] -= quantity
                updates.append((json.dumps(stock), product_id))
                subtotal += row["price"] * quantity
                normalized_items.append({"productId": product_id, "name": row["name"], "category": row["category"], "price": row["price"], "size": size, "qty": quantity})
            zone = db.execute("SELECT name, fee FROM zones WHERE id = ?", (data["zoneId"],)).fetchone()
            if not zone:
                json_response(self, {"error": "منطقة التوصيل غير موجودة"}, HTTPStatus.BAD_REQUEST)
                return
            payload = {"items": normalized_items, "customerName": str(data["customerName"]).strip(), "phone": str(data["phone"]).strip(), "address": str(data["address"]).strip(), "zoneId": data["zoneId"], "zoneName": zone["name"], "zoneFee": zone["fee"], "subtotal": subtotal, "total": subtotal + zone["fee"], "id": order_id, "reference": reference, "status": "جديد", "createdAt": created_at}
            for stock_json, product_id in updates:
                db.execute("UPDATE products SET stock = ? WHERE id = ?", (stock_json, product_id))
            db.execute("INSERT INTO orders VALUES (?, ?, ?, ?, ?)", (order_id, reference, json.dumps(payload, ensure_ascii=False), "جديد", created_at))
        json_response(self, payload, HTTPStatus.CREATED)


if __name__ == "__main__":
    initialize_database()
    port = int(os.environ.get("PORT", "8000"))
    print(f"RGS TOWER running at http://127.0.0.1:{port}")
    ThreadingHTTPServer(("127.0.0.1", port), RGSHandler).serve_forever()
