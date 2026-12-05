"""CLI admin.

    python -m starai.admin buat-user <username>     # buat user / ganti password (password ditanya tanpa tampil)
    python -m starai.admin reset-2fa <username>     # HP hilang: hapus Google Authenticator, daftar ulang saat login
    python -m starai.admin jadikan-admin <username> # beri hak admin
    python -m starai.admin jumlah-user
"""
from __future__ import annotations

import getpass
import os
import sys

from . import auth, db


def main(argv: list[str]) -> int:
    if len(argv) >= 2 and argv[0] == "buat-user":
        username = argv[1]
        password = os.environ.get("STARAI_NEW_PASSWORD") or getpass.getpass("Password baru: ")
        if not os.environ.get("STARAI_NEW_PASSWORD") and getpass.getpass("Ulangi password: ") != password:
            print("Password tidak sama.")
            return 1
        err = auth.validate_new_password(username, password)
        if err:
            print(err)
            return 1
        db.upsert_user(username, auth.hash_password(password))
        print(f"User '{username}' tersimpan.")
        return 0
    if len(argv) >= 2 and argv[0] in ("reset-2fa", "jadikan-admin"):
        user = db.get_user(argv[1])
        if not user:
            print(f"User '{argv[1]}' tidak ada.")
            return 1
        if argv[0] == "reset-2fa":
            db.set_totp(user["id"], None)
            print(f"2FA '{argv[1]}' direset. Pindai QR baru saat login berikutnya.")
        else:
            db.set_admin(user["id"], True)
            print(f"'{argv[1]}' sekarang admin.")
        return 0
    if argv[:1] == ["jumlah-user"]:
        print(db.count_users())
        return 0
    print(__doc__)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
