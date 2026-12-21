import base64
import os
import re
import secrets
import time
from collections import defaultdict, deque

import requests
from flask import Flask, jsonify, render_template, request, session

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.getenv("SESSION_SECRET", secrets.token_hex(32)),
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_SAMESITE="Lax",
    MAX_CONTENT_LENGTH=16 * 1024,
)
API_HOST = "whatsapp-osint.p.rapidapi.com"
API_BASE = f"https://{API_HOST}"
WINDOW_SECONDS = 60
MAX_REQUESTS = 8
recent_requests = defaultdict(deque)

ENDPOINTS = {
    "photo": ("GET", "/base64-encoded-profile"),
    "about": ("GET", "/status"),
    "business": ("GET", "/business-insights"),
    "devices": ("GET", "/devices"),
    "full": ("GET", "/fetch-osint-info"),
    "privacy": ("GET", "/privacy-settings"),
}


def normalize_phone(value):
    # Accept international digits with optional spaces, plus signs and separators.
    phone = re.sub(r"[^0-9]", "", value or "")
    if not phone.isdigit() or not 8 <= len(phone) <= 15:
        raise ValueError("أدخل الرقم الدولي مع رمز الدولة، من 8 إلى 15 رقماً.")
    return phone


def allow_request(client_ip):
    # Basic per-process throttle to prevent accidental API overuse.
    now = time.monotonic()
    bucket = recent_requests[client_ip]
    while bucket and now - bucket[0] > WINDOW_SECONDS:
        bucket.popleft()
    if len(bucket) >= MAX_REQUESTS:
        return False
    bucket.append(now)
    return True


@app.get("/")
def index():
    return render_template("index.html")


@app.get("/healthz")
def health():
    return jsonify(status="ok")


@app.post("/api/login")
def login():
    payload = request.get_json(silent=True) or {}
    expected = os.getenv("APP_PASSWORD", "")
    supplied = str(payload.get("password", ""))
    if not expected:
        return jsonify(error="لم يتم إعداد كلمة مرور التطبيق في Render."), 503
    if not secrets.compare_digest(supplied, expected):
        return jsonify(error="كلمة المرور غير صحيحة."), 401
    session.clear()
    session["authenticated"] = True
    return jsonify(ok=True)


@app.post("/api/logout")
def logout():
    session.clear()
    return jsonify(ok=True)


@app.post("/api/lookup")
def lookup():
    if not session.get("authenticated"):
        return jsonify(error="سجل الدخول أولاً."), 401
    if not request.is_json:
        return jsonify(error="صيغة الطلب غير صحيحة."), 400

    payload = request.get_json(silent=True) or {}
    if payload.get("own_number_confirmed") is not True:
        return jsonify(error="أكد أن الرقم يخصك أو أن لديك تفويضاً صريحاً."), 403

    try:
        phone = normalize_phone(payload.get("phone", ""))
    except ValueError as exc:
        return jsonify(error=str(exc)), 400

    action = payload.get("action")
    if action not in ENDPOINTS:
        return jsonify(error="نوع الفحص غير صالح."), 400

    if not allow_request(request.remote_addr or "unknown"):
        return jsonify(error="تم تجاوز الحد المؤقت. حاول بعد دقيقة."), 429

    api_key = os.getenv("RAPIDAPI_KEY", "").strip()
    if not api_key:
        return jsonify(error="لم تتم إضافة مفتاح RapidAPI في إعدادات الخادم بعد."), 503

    method, path = ENDPOINTS[action]
    headers = {
        "x-rapidapi-key": api_key,
        "x-rapidapi-host": API_HOST,
        "accept": "application/json",
    }

    try:
        response = requests.get(
            API_BASE + path,
            headers=headers,
            params={"number": phone},
            timeout=25,
        )
        response.raise_for_status()
    except requests.Timeout:
        return jsonify(error="انتهت مهلة الاتصال بمزود الخدمة. حاول لاحقاً."), 504
    except requests.HTTPError:
        # Extract only a short provider message; never return credentials or response headers.
        provider_message = ""
        try:
            body = response.json()
            if isinstance(body, dict):
                provider_message = str(body.get("Info") or body.get("message") or body.get("error") or "")
            elif isinstance(body, str):
                provider_message = body
        except ValueError:
            provider_message = response.text[:240]
        provider_message = re.sub(r"[\\r\\n\\t]+", " ", provider_message).strip()[:240]

        if "maintenance" in provider_message.lower():
            return jsonify(error="واجهة WhatsApp OSINT لدى المزود تحت الصيانة حالياً. أعد المحاولة لاحقاً.", provider_status=response.status_code), 503
        if response.status_code == 403:
            return jsonify(error="رفض RapidAPI الطلب (HTTP 403). تحقق من اشتراك الواجهة وصلاحية المفتاح.", provider_status=403, provider_message=provider_message), 502
        return jsonify(error=f"رفض مزود الخدمة الطلب (HTTP {response.status_code}).", provider_status=response.status_code, provider_message=provider_message), 502
    except requests.RequestException:
        return jsonify(error="تعذر الاتصال بمزود الخدمة حالياً."), 502

    content_type = response.headers.get("Content-Type", "").lower()
    if "application/json" in content_type:
        result = response.json()
    else:
        result = response.text[:12000]

    image_data = None
    if action == "photo":
        candidate = None
        if isinstance(result, dict):
            candidate = result.get("data") or result.get("image") or result.get("base64")
        elif isinstance(result, str):
            candidate = result.strip()
        if isinstance(candidate, str):
            candidate = re.sub(r"^data:image/[^;]+;base64,", "", candidate)
            try:
                decoded = base64.b64decode(candidate, validate=True)
                if decoded[:3] == b"\xff\xd8\xff":
                    image_data = "data:image/jpeg;base64," + base64.b64encode(decoded).decode("ascii")
                elif decoded.startswith(b"\x89PNG\r\n\x1a\n"):
                    image_data = "data:image/png;base64," + base64.b64encode(decoded).decode("ascii")
            except (ValueError, base64.binascii.Error):
                pass

    return jsonify(result=result, image=image_data)


@app.errorhandler(413)
def too_large(_error):
    return jsonify(error="حجم الطلب أكبر من المسموح."), 413


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.getenv("PORT", "10000")))
