# Correr: python tests/test_webhook.py  (con las dependencias de requirements.txt instaladas)
import hashlib, hmac, io, json, os, sys, threading
from contextlib import redirect_stdout
from http.server import BaseHTTPRequestHandler, HTTPServer

got = []
chatwoot_status = [200]
alert_status = [200]


class Fake(BaseHTTPRequestHandler):
    def do_POST(self):
        got.append((self.path, self.headers.get("Authorization"), json.loads(self.rfile.read(int(self.headers["Content-Length"])))))
        self.send_response(chatwoot_status[0] if self.path.startswith("/webhooks/") else alert_status[0] if self.path == "/alert" else 200)
        self.end_headers(); self.wfile.write(b"{}")

    def log_message(self, *a):
        pass


srv = HTTPServer(("127.0.0.1", 0), Fake)
threading.Thread(target=srv.serve_forever, daemon=True).start()
BASE = f"http://127.0.0.1:{srv.server_port}"
SECRET = "app-secret"
os.environ.update(
    META_VERIFY_TOKEN="v", CHATWOOT_BASE_URL=BASE, CHATWOOT_ACCOUNT_ID="1", META_APP_SECRET=SECRET,
    PHONE_ROUTING='[{"phone_number_id":"472791571147279","chatwoot_phone":"573002526217","inbox_id":3}]',
    ZENDER_REFERRAL_URL=BASE + "/referral", ZENDER_REFERRAL_SECRET="s" * 32, ZENDER_ALERT_URL=BASE + "/alert",
)
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from fastapi.testclient import TestClient  # noqa: E402
from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402

client = TestClient(app)
PHONE, TEXT = "573001234567", "me siento muy triste"
raw = json.dumps({"object": "whatsapp_business_account", "entry": [{"changes": [{"value": {
    "metadata": {"phone_number_id": "472791571147279", "display_phone_number": "573002526217"},
    "contacts": [{"wa_id": PHONE}],
    "messages": [{"id": "wamid.A", "from": PHONE, "text": {"body": TEXT},
                  "referral": {"ctwa_clid": "ARAk", "source_id": "1202", "source_type": "ad"}}]}}]}]}).encode()
good = "sha256=" + hmac.new(SECRET.encode(), raw, hashlib.sha256).hexdigest()


def post(sig):
    got.clear(); out = io.StringIO()
    with redirect_stdout(out):
        r = client.post("/webhook", content=raw, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"})
    return r, out.getvalue()


# firma valida: llega a Chatwoot y al portal, y el registro no trae telefono ni texto
settings.meta_signature_enforce = True
r, log = post(good)
assert r.status_code == 200 and sorted(g[0] for g in got) == ["/referral", "/webhooks/whatsapp/+573002526217"], got
ref = next(g for g in got if g[0] == "/referral")
assert ref[1] == "Bearer " + "s" * 32 and ref[2]["referral"]["ctwa_clid"] == "ARAk", ref
assert PHONE not in log and TEXT not in log, log
assert "firma de Meta invalida" not in log

# firma invalida con modo obligatorio: se rechaza y no se reenvia nada
r, log = post("sha256=bad")
assert r.status_code == 403 and got == [], (r.status_code, got)

# firma invalida en modo aviso: se registra pero el mensaje pasa
settings.meta_signature_enforce = False
r, log = post("")
assert r.status_code == 200 and len(got) == 2 and "firma de Meta invalida" in log, (got, log)

# Chatwoot con error 5xx: se le pide a Meta reintentar (503) y el referral igual se reenvia
settings.meta_signature_enforce = True
chatwoot_status[0] = 502
r, log = post(good)
assert r.status_code == 503 and "/referral" in [g[0] for g in got], (r.status_code, got)
chatwoot_status[0] = 200

# Chatwoot caido (no responde): tambien 503, el mensaje no se pierde
settings.chatwoot_base_url = "http://127.0.0.1:1"
r, log = post(good)
assert r.status_code == 503 and PHONE not in log and TEXT not in log, (r.status_code, log)
settings.chatwoot_base_url = BASE

# aviso de plantilla pausada: va al portal con el secreto, nunca a Chatwoot
alert_raw = json.dumps({"object": "whatsapp_business_account", "entry": [{"changes": [{"field": "message_template_status_update",
    "value": {"event": "PAUSED", "message_template_name": "recordatorio_24h_zender", "reason": "LOW_QUALITY"}}]}]}).encode()
def post_alert():
    got.clear()
    sig = "sha256=" + hmac.new(SECRET.encode(), alert_raw, hashlib.sha256).hexdigest()
    with redirect_stdout(io.StringIO()):
        return client.post("/webhook", content=alert_raw, headers={"X-Hub-Signature-256": sig, "Content-Type": "application/json"})
r = post_alert()
assert r.status_code == 200 and [g[0] for g in got] == ["/alert"], (r.status_code, got)
assert got[0][1] == "Bearer " + "s" * 32 and got[0][2]["alerts"][0]["value"]["event"] == "PAUSED", got

# portal con error 5xx: 503 para que Meta reintente el aviso
alert_status[0] = 500
r = post_alert()
assert r.status_code == 503 and [g[0] for g in got] == ["/alert"], (r.status_code, got)
alert_status[0] = 200

# la ruta que mandaba WhatsApp desde Chatwoot ya no existe
assert client.post("/chatwoot-events", json={}).status_code == 404
print("OK")
