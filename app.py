import json
import os
from flask import Flask, request, jsonify
import firebase_admin
from firebase_admin import credentials, messaging

app = Flask(__name__)

cred_json = os.environ.get("FIREBASE_CREDENTIALS_JSON")
if not cred_json:
    raise ValueError("FIREBASE_CREDENTIALS_JSON is missing")

cred = credentials.Certificate(json.loads(cred_json))
firebase_admin.initialize_app(cred)


@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "ok"}), 200


@app.route("/send", methods=["POST"])
def send_push():
    payload = request.get_json(silent=True) or {}
    token = (payload.get("token") or "").strip()
    msg_type = (payload.get("type") or "message").strip()

    if not token:
        return jsonify({"error": "missing token"}), 400

    if msg_type == "call":
        call_id = (payload.get("callId") or "").strip()
        caller_id = (payload.get("callerId") or "").strip()
        caller_name = (payload.get("callerName") or "متصل").strip()
        is_video = str(payload.get("isVideo") or "false").lower() == "true"

        if not call_id or not caller_id:
            return jsonify({"error": "missing callId or callerId"}), 400

        msg = messaging.Message(
            token=token,
            data={
                "type": "call",
                "callId": call_id,
                "callerId": caller_id,
                "callerName": caller_name,
                "isVideo": "true" if is_video else "false",
            },
            android=messaging.AndroidConfig(
                priority="high",
            ),
        )
    else:
        title = (payload.get("title") or "New Message").strip()
        body = (payload.get("body") or "").strip()
        chat_id = (payload.get("chatId") or "").strip()
        sender_id = (payload.get("senderId") or "").strip()

        if not body:
            return jsonify({"error": "missing body"}), 400

        msg = messaging.Message(
            token=token,
            data={
                "type": "message",
                "chatId": chat_id,
                "senderId": sender_id,
                "senderName": title,
                "text": body,
            },
            android=messaging.AndroidConfig(
                priority="high",
            ),
        )

    try:
        res = messaging.send(msg)
        return jsonify({"ok": True, "id": res}), 200
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
