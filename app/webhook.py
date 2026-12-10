import copy
import hashlib
import hmac
import json as _json
import re
import traceback

import os

import httpx
from fastapi import APIRouter, Request
from fastapi.responses import PlainTextResponse

from app.config import settings

router = APIRouter()

# Zender: los mensajes que llegan desde un anuncio de Meta (Click-to-WhatsApp) traen
# `referral` con el id del anuncio y el ctwa_clid. Se reenvian al portal para atribuir
# la cita y avisarle a Meta. Sin estas dos variables no se hace nada.
REFERRAL_URL = os.getenv("ZENDER_REFERRAL_URL", "")
REFERRAL_SECRET = os.getenv("ZENDER_REFERRAL_SECRET", "")


async def _forward_referrals(payload: dict) -> None:
    if not REFERRAL_URL or not REFERRAL_SECRET:
        return
    for entry in payload.get("entry", []):
        for change in entry.get("changes", []):
            value = change.get("value", {})
            contacts = value.get("contacts", [])
            for message in value.get("messages", []):
                referral = message.get("referral")
                if not referral:
                    continue
                phone = (contacts[0].get("wa_id") if contacts else "") or message.get("from", "")
                body = {
                    "wa_message_id": message.get("id", ""),
                    "phone": phone,
                    "referral": {
                        k: referral.get(k)
                        for k in ("ctwa_clid", "source_id", "source_type", "source_url", "headline")
                        if referral.get(k)
                    },
                }
                try:
                    async with httpx.AsyncClient(timeout=5) as client:
                        r = await client.post(
                            REFERRAL_URL,
                            json=body,
                            headers={"Authorization": f"Bearer {REFERRAL_SECRET}"},
                        )
                        print(f"[referral] -> {r.status_code}")
                except Exception as e:
                    print(f"[referral] error: {e}")

# Zender: avisos de Meta sobre plantillas y calidad del numero. No son mensajes: van al
# portal (campanita del equipo), nunca a Chatwoot. Sin ZENDER_ALERT_URL se descartan.
ALERT_URL = os.getenv("ZENDER_ALERT_URL", "")
ALERT_FIELDS = {"message_template_status_update", "message_template_quality_update", "phone_number_quality_update"}


async def _forward_alerts(alerts: list) -> bool:
    """True si el portal los recibio (o no hay a donde mandarlos); False para que Meta reintente."""
    if not ALERT_URL or not REFERRAL_SECRET:
        print(f"[alert] {len(alerts)} descartados: falta ZENDER_ALERT_URL")
        return True
    try:
        async with httpx.AsyncClient(timeout=5) as client:
            r = await client.post(
                ALERT_URL,
                json={"alerts": alerts},
                headers={"Authorization": f"Bearer {REFERRAL_SECRET}"},
            )
        print(f"[alert] -> {r.status_code}")
        return r.status_code < 500
    except Exception as e:
        print(f"[alert] error: {e}")
        return False


def _signature_ok(raw: bytes, header: str) -> bool:
    expected = "sha256=" + hmac.new(settings.meta_app_secret.encode(), raw, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, header or "")


_BSUID_RE = re.compile(r"^[A-Z]{2}\.[A-Za-z0-9+/=_-]{10,}$")


def _is_bsuid(value: str) -> bool:
    return bool(_BSUID_RE.match(value or ""))


def _normalize(value: str) -> str:
    """Strip non-digits and fix missing trunk digit for Mexican numbers.

    Mexico: 52XXXXXXXXXX (12 digits, no trunk) → 521XXXXXXXXXX (13 digits).
    Extend here for other countries that have the same trunk-digit issue (e.g. Argentina 549...).
    """
    digits = re.sub(r"\D", "", value or "")
    if digits.startswith("52") and not digits.startswith("521") and len(digits) == 12:
        return "521" + digits[2:]
    return digits


@router.get("/webhook")
async def verify(request: Request):
    mode = request.query_params.get("hub.mode")
    token = request.query_params.get("hub.verify_token")
    challenge = request.query_params.get("hub.challenge", "")
    if mode == "subscribe" and token == settings.meta_verify_token:
        return PlainTextResponse(challenge)
    return PlainTextResponse("forbidden", status_code=403)


@router.post("/webhook")
async def receive(request: Request):
    try:
        raw = await request.body()
        if settings.meta_app_secret:
            ok = _signature_ok(raw, request.headers.get("X-Hub-Signature-256", ""))
            if not ok:
                print("[webhook] firma de Meta invalida")
                if settings.meta_signature_enforce:
                    return PlainTextResponse("forbidden", status_code=403)

        body = _json.loads(raw)

        if body.get("object") != "whatsapp_business_account":
            return {"status": "ignored"}

        alerts = [
            {"field": c.get("field"), "value": c.get("value", {})}
            for e in body.get("entry", [])
            for c in e.get("changes", [])
            if c.get("field") in ALERT_FIELDS
        ]
        if alerts:
            if not await _forward_alerts(alerts):
                return PlainTextResponse("portal no disponible", status_code=503)
            for e in body.get("entry", []):
                e["changes"] = [c for c in e.get("changes", []) if c.get("field") not in ALERT_FIELDS]
            if not any(e.get("changes") for e in body.get("entry", [])):
                return {"status": "ok"}

        payload = copy.deepcopy(body)

        # Extract phone_number_id from the first change to find the routing entry.
        # All changes in a single webhook payload come from the same phone number.
        phone_number_id = None
        for entry in payload.get("entry", []):
            for change in entry.get("changes", []):
                phone_number_id = change.get("value", {}).get("metadata", {}).get("phone_number_id", "")
                if phone_number_id:
                    break
            if phone_number_id:
                break

        route = settings.route_by_phone_number_id(phone_number_id) if phone_number_id else None
        if not route:
            print(f"[webhook] no route for phone_number_id={phone_number_id!r} — check PHONE_ROUTING")
            return {"status": "ok"}

        target_phone = route["chatwoot_phone"]

        # Normalize contacts in every change:
        # 1. Replace BSUID in wa_id with the real phone from `from` field.
        # 2. Normalize trunk digit (e.g. Mexico 52XXXXXXXXXX → 521XXXXXXXXXX).
        # 3. Overwrite display_phone_number with target_phone so Chatwoot's
        #    internal inbox lookup matches (real Meta payloads include trunk digit
        #    in display_phone_number but inboxes are registered without it).
        for entry in payload.get("entry", []):
            for change in entry.get("changes", []):
                value = change.get("value", {})

                contacts = value.get("contacts", [])
                messages = value.get("messages", [])

                if messages and contacts:
                    wa_id = contacts[0].get("wa_id", "")
                    from_number = messages[0].get("from", "")

                    if _is_bsuid(wa_id):
                        normalized = _normalize(from_number)
                        contacts[0]["wa_id"] = normalized
                        print("[webhook] BSUID reemplazado por telefono")
                    else:
                        normalized = _normalize(wa_id or from_number)
                        if normalized != wa_id:
                            contacts[0]["wa_id"] = normalized
                            print("[webhook] telefono normalizado")

                meta = value.get("metadata", {})
                if meta:
                    meta["display_phone_number"] = target_phone

        chatwoot_url = f"{settings.chatwoot_base_url}/webhooks/whatsapp/+{target_phone}"

        # Zender: el referral se reenvia aunque Chatwoot falle (el portal ignora repetidos).
        await _forward_referrals(payload)

        async with httpx.AsyncClient(timeout=10) as client:
            r = await client.post(chatwoot_url, json=payload)
        print(f"[webhook] phone_number_id={phone_number_id} -> chatwoot {r.status_code}")
        if r.status_code >= 500:
            # Meta reintenta hasta por 7 dias; Chatwoot descarta repetidos por id del mensaje.
            return PlainTextResponse("chatwoot no disponible", status_code=503)

    except Exception as e:
        # Ante cualquier error (Chatwoot caido, timeout, bug) se le pide a Meta que reintente
        # en vez de perder el mensaje del paciente.
        print(f"[webhook] error: {type(e).__name__}\n{traceback.format_exc(limit=3)}")
        return PlainTextResponse("error", status_code=503)

    return {"status": "ok"}
