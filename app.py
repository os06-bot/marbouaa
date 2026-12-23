from collections import defaultdict, deque
from datetime import timedelta
import json
import logging
import os
import threading
import time
from urllib.request import Request, urlopen

from flask import Flask, jsonify, make_response, request
import firebase_admin
from firebase_admin import auth as fb_auth, credentials, messaging

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("marbouaa-server")

app = Flask(__name__)
SERVER_START_TS = time.time()
SERVER_VERSION = "2.3.0"
REQUIRE_PUSH_AUTH = (os.environ.get("REQUIRE_PUSH_AUTH") or "false").lower() == "true"

cred_json = os.environ.get("FIREBASE_CREDENTIALS_JSON")
if not cred_json:
    raise ValueError("FIREBASE_CREDENTIALS_JSON is missing")

cred = credentials.Certificate(json.loads(cred_json))
firebase_admin.initialize_app(cred)

ALLOWED_ORIGINS = {
    "https://marbouaa.web.app",
    "https://marbouaa.firebaseapp.com",
}

DEFAULT_ICE_SERVERS = [
    {"urls": "stun:stun.l.google.com:19302"},
    {"urls": "stun:stun1.l.google.com:19302"},
    {"urls": "stun:stun.cloudflare.com:3478"},
    {"urls": "stun:openrelay.metered.ca:80"},
    {
        "urls": "turn:openrelay.metered.ca:80",
        "username": "openrelayproject",
        "credential": "openrelayproject",
    },
    {
        "urls": "turn:openrelay.metered.ca:443",
        "username": "openrelayproject",
        "credential": "openrelayproject",
    },
    {
        "urls": "turn:openrelay.metered.ca:443?transport=tcp",
        "username": "openrelayproject",
        "credential": "openrelayproject",
    },
    {"urls": "stun:global.stun.twilio.com:3478"},
]

_ice_lock = threading.Lock()
_dynamic_ice_cache = {"fetched_at": 0.0, "ttl": 300.0, "servers": []}

_rate_lock = threading.Lock()
_rate_buckets = defaultdict(deque)
_last_rate_sweep = time.time()
RATE_LIMIT_SEND_MAX = 60
RATE_LIMIT_ICE_MAX = 120
RATE_LIMIT_WINDOW_SEC = 60.0
RATE_SWEEP_INTERVAL_SEC = 120.0
MAX_RATE_KEYS = 4096


def _safe_str(raw_value, max_len: int = 512) -> str:
    if raw_value is None or not isinstance(raw_value, (str, int, float, bool)):
        return ""
    return str(raw_value).strip()[:max_len]


def _safe_http_url(raw_value, max_len: int = 512) -> str:
    val = _safe_str(raw_value, max_len=max_len)
    if not val:
        return ""
    if val.startswith("https://") or val.startswith("http://"):
        return val
    return ""


def _client_ip() -> str:
    forwarded = (request.headers.get("X-Forwarded-For") or "").strip()
    if forwarded:
        # On Render's reverse proxy, the rightmost hop appended by the platform
        # is not spoofable by the client.
        parts = [p.strip() for p in forwarded.split(",") if p.strip()]
        if parts:
            return parts[-1]
    return (request.remote_addr or "unknown").strip()


def _is_rate_limited(bucket_key: str, max_requests: int) -> bool:
    global _last_rate_sweep
    now = time.time()
    with _rate_lock:
        if now - _last_rate_sweep > RATE_SWEEP_INTERVAL_SEC or len(_rate_buckets) > MAX_RATE_KEYS:
            stale_keys = [
                k for k, q in _rate_buckets.items()
                if not q or now - q[-1] > RATE_LIMIT_WINDOW_SEC
            ]
            for k in stale_keys:
                _rate_buckets.pop(k, None)
            if len(_rate_buckets) > MAX_RATE_KEYS:
                _rate_buckets.clear()
            _last_rate_sweep = now

        bucket = _rate_buckets[bucket_key]
        while bucket and now - bucket[0] > RATE_LIMIT_WINDOW_SEC:
            bucket.popleft()
        if len(bucket) >= max_requests:
            return True
        bucket.append(now)
        return False


def _verify_optional_firebase_auth():
    auth_header = (request.headers.get("Authorization") or "").strip()
    if not auth_header:
        if REQUIRE_PUSH_AUTH:
            return None, ("missing_authorization", 401)
        return None, None
    if not auth_header.startswith("Bearer "):
        return None, ("invalid_authorization_header", 401)
    id_token = auth_header[7:].strip()
    if not id_token:
        return None, ("empty_token", 401)
    try:
        decoded = fb_auth.verify_id_token(id_token)
        return decoded.get("uid"), None
    except Exception:
        return None, ("invalid_or_expired_token", 401)


def _resolve_ice_servers():
    servers = []

    custom_json = (os.environ.get("CUSTOM_ICE_SERVERS_JSON") or "").strip()
    if custom_json:
        try:
            parsed = json.loads(custom_json)
            if isinstance(parsed, list):
                servers.extend(item for item in parsed if isinstance(item, dict))
        except Exception as e:
            logger.warning("Failed to parse CUSTOM_ICE_SERVERS_JSON: %s", type(e).__name__)

    metered_url = (os.environ.get("METERED_CREDENTIALS_URL") or "").strip()
    if metered_url.startswith("https://"):
        now = time.time()
        should_fetch = False
        cached = []
        with _ice_lock:
            cached = list(_dynamic_ice_cache["servers"])
            should_fetch = (now - _dynamic_ice_cache["fetched_at"]) > _dynamic_ice_cache["ttl"]
        if should_fetch:
            try:
                req = Request(metered_url, headers={"User-Agent": "MarbouaaServer/2.3"})
                with urlopen(req, timeout=3) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8"))
                        if isinstance(data, list):
                            cleaned = [item for item in data if isinstance(item, dict)]
                            with _ice_lock:
                                _dynamic_ice_cache["servers"] = cleaned
                                _dynamic_ice_cache["fetched_at"] = now
                                _dynamic_ice_cache["ttl"] = 300.0
                            cached = cleaned
            except Exception as e:
                logger.warning("Metered ICE fetch failed: %s", type(e).__name__)
                # Back off for 60s instead of stalling every /ice request for 3s
                with _ice_lock:
                    _dynamic_ice_cache["fetched_at"] = now
                    _dynamic_ice_cache["ttl"] = 60.0
        servers.extend(cached)

    servers.extend(DEFAULT_ICE_SERVERS)
    return servers


@app.after_request
def add_cors_headers(response):
    origin = (request.headers.get("Origin") or "").strip()
    if (
        origin in ALLOWED_ORIGINS
        or origin.startswith("http://localhost:")
        or origin.startswith("http://127.0.0.1:")
    ):
        response.headers["Access-Control-Allow-Origin"] = origin
        response.headers["Vary"] = "Origin"
    elif request.path in ("/", "/health"):
        response.headers["Access-Control-Allow-Origin"] = "*"

    response.headers["Access-Control-Allow-Methods"] = "GET, POST, HEAD, OPTIONS"
    response.headers["Access-Control-Allow-Headers"] = "Content-Type, Authorization"
    response.headers["Access-Control-Max-Age"] = "86400"
    return response


@app.route("/", methods=["GET", "HEAD"])
def home():
    if request.method == "HEAD":
        return make_response("", 200)
    return jsonify(
        {
            "status": "ok",
            "service": "marbouaa-server",
            "version": SERVER_VERSION,
        }
    ), 200


@app.route("/health", methods=["GET", "HEAD", "OPTIONS"])
def health():
    if request.method in ("HEAD", "OPTIONS"):
        return make_response("", 200 if request.method == "HEAD" else 204)
    return jsonify(
        {
            "status": "ok",
            "service": "marbouaa-server",
            "version": SERVER_VERSION,
            "uptimeSec": int(time.time() - SERVER_START_TS),
            "firebaseReady": True,
            "authEnforced": REQUIRE_PUSH_AUTH,
        }
    ), 200


@app.route("/ice", methods=["GET", "OPTIONS"])
def get_ice_servers():
    if request.method == "OPTIONS":
        return make_response("", 204)
    if _is_rate_limited(f"ice:{_client_ip()}", RATE_LIMIT_ICE_MAX):
        return jsonify({"ok": False, "error": "rate_limited"}), 429
    return jsonify(
        {
            "ok": True,
            "iceServers": _resolve_ice_servers(),
            "ttlSec": 900,
        }
    ), 200


@app.route("/send", methods=["POST", "OPTIONS"])
def send_push():
    if request.method == "OPTIONS":
        return make_response("", 204)

    if _is_rate_limited(f"send:{_client_ip()}", RATE_LIMIT_SEND_MAX):
        return jsonify({"ok": False, "error": "rate_limited"}), 429

    verified_uid, auth_err = _verify_optional_firebase_auth()
    if auth_err is not None:
        return jsonify({"ok": False, "error": auth_err[0]}), auth_err[1]

    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        return jsonify({"ok": False, "error": "invalid_json_object"}), 400

    token = _safe_str(payload.get("token"), max_len=1024)
    msg_type = _safe_str(payload.get("type") or "message", max_len=32)

    if not token:
        return jsonify({"ok": False, "error": "missing token"}), 400

    if msg_type == "call":
        call_id = _safe_str(payload.get("callId"), max_len=128)
        caller_id = _safe_str(payload.get("callerId"), max_len=128)
        if not call_id or not caller_id:
            return jsonify({"ok": False, "error": "missing callId or callerId"}), 400
        if verified_uid and verified_uid != caller_id:
            return jsonify({"ok": False, "error": "caller_mismatch"}), 403
        caller_name = _safe_str(payload.get("callerName") or "متصل", max_len=120) or "متصل"
        caller_photo = _safe_http_url(payload.get("callerPhoto"))
        is_video = _safe_str(payload.get("isVideo") or "false", max_len=10).lower() == "true"

        msg = messaging.Message(
            token=token,
            data={
                "type": "call",
                "callId": call_id,
                "callerId": caller_id,
                "callerName": caller_name,
                "callerPhoto": caller_photo,
                "isVideo": "true" if is_video else "false",
            },
            android=messaging.AndroidConfig(
                priority="high",
                ttl=timedelta(seconds=45),
            ),
            apns=messaging.APNSConfig(
                headers={
                    "apns-push-type": "background",
                    "apns-priority": "10",
                    "apns-expiration": str(int(time.time()) + 45),
                },
                payload=messaging.APNSPayload(aps=messaging.Aps(content_available=True)),
            ),
        )
    elif msg_type == "call_cancel":
        call_id = _safe_str(payload.get("callId"), max_len=128)
        caller_id = _safe_str(payload.get("callerId"), max_len=128)
        if not call_id:
            return jsonify({"ok": False, "error": "missing callId"}), 400
        if verified_uid and caller_id and verified_uid != caller_id:
            return jsonify({"ok": False, "error": "caller_mismatch"}), 403

        msg = messaging.Message(
            token=token,
            data={
                "type": "call_cancel",
                "callId": call_id,
            },
            android=messaging.AndroidConfig(
                priority="high",
                ttl=timedelta(seconds=30),
            ),
            apns=messaging.APNSConfig(
                headers={
                    "apns-push-type": "background",
                    "apns-priority": "5",
                    "apns-expiration": str(int(time.time()) + 30),
                },
                payload=messaging.APNSPayload(aps=messaging.Aps(content_available=True)),
            ),
        )
    else:
        title = _safe_str(payload.get("title") or payload.get("senderName") or "رسالة جديدة", max_len=120) or "رسالة جديدة"
        body = _safe_str(payload.get("body") or payload.get("text"), max_len=1000)
        chat_id = _safe_str(payload.get("chatId"), max_len=128)
        sender_id = _safe_str(payload.get("senderId"), max_len=128)
        if verified_uid and sender_id and verified_uid != sender_id:
            return jsonify({"ok": False, "error": "sender_mismatch"}), 403
        if verified_uid and not sender_id:
            sender_id = verified_uid

        if not body:
            return jsonify({"ok": False, "error": "missing body"}), 400

        android_kwargs = {
            "priority": "high",
            "ttl": timedelta(hours=24),
        }
        if chat_id:
            android_kwargs["collapse_key"] = chat_id[:64]

        msg = messaging.Message(
            token=token,
            data={
                "type": "message",
                "chatId": chat_id,
                "senderId": sender_id,
                "senderName": title,
                "text": body,
            },
            android=messaging.AndroidConfig(**android_kwargs),
            apns=messaging.APNSConfig(
                headers={"apns-push-type": "background", "apns-priority": "5"},
                payload=messaging.APNSPayload(aps=messaging.Aps(content_available=True)),
            ),
        )

    try:
        res = messaging.send(msg)
        return jsonify({"ok": True, "id": res}), 200
    except messaging.UnregisteredError:
        return jsonify({"ok": False, "error": "unregistered_token"}), 410
    except Exception as e:
        logger.error("FCM send failed: %s", type(e).__name__)
        return jsonify({"ok": False, "error": "push_send_failed"}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
