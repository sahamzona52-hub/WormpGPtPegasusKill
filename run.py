#!/usr/bin/env python3
"""Launcher — jalankan dari root project"""
import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "api"))

from api.index import app

if __name__ == "__main__":
    print("=" * 60)
    print("  PegasusMetaSec — SaaS Edition v5.0")
    print("=" * 60)
    print("  Login:     http://localhost:5000/login")
    print("  Chat:      http://localhost:5000/")
    print("  Pricing:   http://localhost:5000/pricing")
    print("  Dashboard: http://localhost:5000/dashboard")
    print("  Admin:     http://localhost:5000/admin")
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=True)