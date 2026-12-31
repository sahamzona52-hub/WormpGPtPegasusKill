from flask import Blueprint, request, jsonify
from security import require_admin
from database import db
from payment import verify_and_activate

admin_bp = Blueprint("admin", __name__)

@admin_bp.route("/api/admin/stats")
@require_admin
def admin_stats():
    return jsonify(db.get_stats())

@admin_bp.route("/api/admin/payments")
@require_admin
def admin_payments():
    return jsonify(db.list_payments())

@admin_bp.route("/api/admin/users")
@require_admin
def admin_users():
    return jsonify(db.list_users())

@admin_bp.route("/api/admin/audit")
@require_admin
def admin_audit():
    return jsonify(db.list_audit())

@admin_bp.route("/api/admin/payments/<int:pid>/verify", methods=["POST"])
@require_admin
def admin_verify(pid):
    data = request.get_json(silent=True) or {}
    note = data.get("note", "")
    ok, msg = verify_and_activate(pid, request.user["uid"], note)
    if not ok:
        return jsonify({"ok": False, "error": msg}), 400
    db.log_audit(request.user["uid"], "verify_payment", f"pid={pid} note={note}")
    return jsonify({"ok": True, "message": msg})

@admin_bp.route("/api/admin/payments/<int:pid>/reject", methods=["POST"])
@require_admin
def admin_reject(pid):
    db.reject_payment(pid, request.user["uid"])
    db.log_audit(request.user["uid"], "reject_payment", f"pid={pid}")
    return jsonify({"ok": True})
