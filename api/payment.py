import secrets, string
from datetime import datetime
from config import PLANS, QRIS_STATIC_URL, plan_expiry
from database import db

def generate_unique_code() -> str:
    """Kode unik 6 digit untuk verifikasi manual admin"""
    return "PSG" + "".join(secrets.choice(string.digits) for _ in range(6))

def create_payment(user_id: int, plan_id: str):
    if plan_id not in PLANS:
        return None, "Invalid plan"
    plan = PLANS[plan_id]
    code = generate_unique_code()
    while db.get_payment(unique_code=code):
        code = generate_unique_code()
    pid = db.create_payment(user_id, plan_id, plan["price"], code)
    return {
        "id": pid,
        "plan": plan,
        "unique_code": code,
        "amount": plan["price"],
        "qris_url": QRIS_STATIC_URL,
        "instructions": (
            f"1. Scan QRIS di bawah\n"
            f"2. Bayar tepat Rp {plan['price']:,}\n"
            f"3. Sertakan kode unik: {code}\n"
            f"4. Tunggu verifikasi admin (max 5 menit)\n"
            f"5. Paket aktif otomatis setelah verified"
        ),
    }, None

def verify_and_activate(payment_id: int, admin_id: int, note: str = ""):
    """Admin verifies payment → activate plan + add balance"""
    p = db.get_payment(pid=payment_id)
    if not p or p["status"] != "pending":
        return False, "Payment not pending"
    ok = db.verify_payment(payment_id, admin_id, note)
    if not ok:
        return False, "Verify failed"
    plan = PLANS[p["plan_id"]]
    expires = plan_expiry(p["plan_id"]).isoformat()
    db.update_user_plan(p["user_id"], p["plan_id"], expires)
    db.add_balance(p["user_id"], p["amount"], note=f"Plan {plan['name']} activated")
    return True, f"Activated {plan['name']} for user {p['user_id']}"

def check_plan_active(user: dict) -> bool:
    if not user or not user.get("plan_expires_at"):
        return False
    try:
        return datetime.fromisoformat(user["plan_expires_at"]) > datetime.utcnow()
    except Exception:
        return False