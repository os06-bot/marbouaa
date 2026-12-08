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
    data = request.get_json(silent=True) or {}
    token = (data.get("token") or "").strip()
    title = (data.get("title") or "—”«·… ÃœÌœ…").strip()
    body = (data.get("body") or "").strip()
    chat_id = (data.get("chatId") or "").strip()

    if not token or not body:
        return jsonify({"error": "missing token or body"}), 400

    msg = messaging.Message(
        token=token,
        notification=messaging.Notification(
            title=title,
            body=body,
        ),
        data={
            "chatId": chat_id,
            "senderName": title,
            "text": body,
        },
        android=messaging.AndroidConfig(
            priority="high",
            notification=messaging.AndroidNotification(
                channel_id="marbouaa_messages",
                sound="default",
            ),
        ),
    )

    try:
        res = messaging.send(msg)
        return jsonify({"ok": True, "id": res}), 200
    except Exception as e:
        return jsonify({"ok": False, "error": str(e)}), 500

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))