import uuid
import requests
from api.config import QRIS_API_URL, QRIS_API_KEY, MERCHANT_ID, PLANS


def create_qris_payment(user_id: int, plan_key: str):
    plan = PLANS.get(plan_key)
    if not plan:
        return None, "Plan tidak valid"

    ref = f"PGS-{user_id}-{uuid.uuid4().hex[:10].upper()}"

    # Mode simulasi jika QRIS_API_KEY kosong
    if not QRIS_API_KEY:
        qr_url = (
            f"https://api.qrserver.com/v1/create-qr-code/?size=300x300&data="
            f"PEGASUSMETASEC|REF:{ref}|AMOUNT:{plan['price']}|PLAN:{plan_key}"
        )
        return {
            "qris_url": qr_url,
            "reference": ref,
            "amount": plan["price"],
            "plan": plan,
            "simulated": True,
        }, None

    # Mode real: panggil gateway QRIS
    try:
        headers = {
            "Authorization": f"Bearer {QRIS_API_KEY}",
            "Content-Type": "application/json",
        }
        payload = {
            "merchant_id": MERCHANT_ID,
            "amount": plan["price"],
            "currency": "IDR",
            "reference": ref,
            "description": f"{plan['name']} - PegasusMetaSec",
        }
        r = requests.post(f"{QRIS_API_URL}/qris/create", headers=headers, json=payload, timeout=15)
        if r.status_code in (200, 201):
            data = r.json()
            return {
                "qris_url": data.get("qris_url") or data.get("qr_code_url"),
                "reference": data.get("reference", ref),
                "amount": plan["price"],
                "plan": plan,
                "simulated": False,
            }, None
        return None, f"Gateway error: HTTP {r.status_code}"
    except Exception as e:
        return None, f"Payment error: {str(e)}"


def check_payment_status(reference: str):
    if not QRIS_API_KEY:
        return {"status": "pending", "simulated": True}
    try:
        headers = {"Authorization": f"Bearer {QRIS_API_KEY}"}
        r = requests.get(f"{QRIS_API_URL}/qris/status/{reference}", headers=headers, timeout=10)
        if r.status_code == 200:
            return r.json()
        return {"status": "unknown"}
    except Exception:
        return {"status": "unknown"}