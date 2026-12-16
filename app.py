from collections import defaultdict, deque
from datetime import timedelta
import json
import os
import time
from urllib.request import Request, urlopen

from flask import Flask, jsonify, make_response, request
import firebase_admin
from firebase_admin import auth as fb_auth, credentials, messaging

app = Flask(__name__)
SERVER_START_TS = time.time()
SERVER_VERSION = "2.2.0"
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

_dynamic_ice_cache = {"fetched_at": 0.0, "servers": []}
_rate_buckets = defaultdict(deque)
RATE_LIMIT_MAX = 60
RATE_LIMIT_WINDOW_SEC = 60.0


def _is_rate_limited(client_ip: str) -> bool:
    now = time.time()
    bucket = _rate_buckets[client_ip]
    while bucket and now - bucket[0] > RATE_LIMIT_WINDOW_SEC:
        bucket.popleft()
    if len(bucket) >= RATE_LIMIT_MAX:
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


def _safe_http_url(raw_value: str, max_len: int = 512) -> str:
    val = (raw_value or "").strip()
    if not val or len(val) > max_len:
        return ""
    if val.startswith("https://") or val.startswith("http://"):
        return val
    return ""


def _resolve_ice_servers():
    servers = []

    custom_json = (os.environ.get("CUSTOM_ICE_SERVERS_JSON") or "").strip()
    if custom_json:
        try:
            parsed = json.loads(custom_json)
            if isinstance(parsed, list):
                servers.extend(item for item in parsed if isinstance(item, dict))
        except Exception:
            pass

    metered_url = (os.environ.get("METERED_CREDENTIALS_URL") or "").strip()
    if metered_url.startswith("https://"):
        now = time.time()
        if now - _dynamic_ice_cache["fetched_at"] > 300:
            try:
                req = Request(metered_url, headers={"User-Agent": "MarbouaaServer/2.2"})
                with urlopen(req, timeout=3) as resp:
                    if resp.status == 200:
                        data = json.loads(resp.read().decode("utf-8"))
                        if isinstance(data, list):
                            _dynamic_ice_cache["servers"] = [
                                item for item in data if isinstance(item, dict)
                            ]
                            _dynamic_ice_cache["fetched_at"] = now
            except Exception:
                pass
        servers.extend(_dynamic_ice_cache["servers"])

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
    else:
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

    client_ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "unknown").split(",")[0].strip()
    if _is_rate_limited(client_ip):
        return jsonify({"ok": False, "error": "rate_limited"}), 429

    verified_uid, auth_err = _verify_optional_firebase_auth()
    if auth_err is not None:
        return jsonify({"ok": False, "error": auth_err[0]}), auth_err[1]

    payload = request.get_json(silent=True) or {}
    token = (payload.get("token") or "").strip()
    msg_type = (payload.get("type") or "message").strip()

    if not token:
        return jsonify({"ok": False, "error": "missing token"}), 400

    if msg_type == "call":
        call_id = (payload.get("callId") or "").strip()
        caller_id = (payload.get("callerId") or "").strip()
        if verified_uid and caller_id and verified_uid != caller_id:
            return jsonify({"ok": False, "error": "caller_mismatch"}), 403
        caller_name = ((payload.get("callerName") or "متصل").strip())[:120]
        caller_photo = _safe_http_url(payload.get("callerPhoto") or "")
        is_video = str(payload.get("isVideo") or "false").lower() == "true"

        if not call_id or not caller_id:
            return jsonify({"ok": False, "error": "missing callId or callerId"}), 400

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
                    "apns-priority": "10",
                    "apns-expiration": str(int(time.time()) + 45),
                },
            ),
        )
    elif msg_type == "call_cancel":
        call_id = (payload.get("callId") or "").strip()
        if not call_id:
            return jsonify({"ok": False, "error": "missing callId"}), 400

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
        )
    else:
        title = ((payload.get("title") or payload.get("senderName") or "رسالة جديدة").strip())[:120]
        body = ((payload.get("body") or payload.get("text") or "").strip())[:1000]
        chat_id = (payload.get("chatId") or "").strip()
        sender_id = (payload.get("senderId") or "").strip()
        if verified_uid and sender_id and verified_uid != sender_id:
            return jsonify({"ok": False, "error": "sender_mismatch"}), 403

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
        )

    try:
        res = messaging.send(msg)
        return jsonify({"ok": True, "id": res}), 200
    except messaging.UnregisteredError:
        return jsonify({"ok": False, "error": "unregistered_token"}), 410
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
