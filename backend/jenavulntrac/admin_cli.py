"""Instance administration: `jvt-admin create-admin EMAIL`, `jvt-admin seed-demo`, `jvt-admin sync-kev`."""

import argparse
import getpass
import os
import sys

from sqlalchemy import select

from .db import SessionLocal
from .models import User


def main() -> None:
    ap = argparse.ArgumentParser(prog="jvt-admin")
    sub = ap.add_subparsers(dest="cmd", required=True)
    c = sub.add_parser("create-admin", help="create or promote an instance admin")
    c.add_argument("email")
    c.add_argument("--name", default="")
    sub.add_parser("seed-demo", help="create the public read-only demo organization")
    sub.add_parser("seed-demo-ai", help="attach pre-written AI explanations to demo findings")
    sub.add_parser("sync-kev", help="download the CISA KEV catalog now")
    args = ap.parse_args()
    db = SessionLocal()
    try:
        if args.cmd == "create-admin":
            from .api.auth import create_user_with_org
            email = args.email.strip().lower()
            user = db.scalar(select(User).where(User.email == email))
            if not user:
                pw = os.environ.get("JVT_ADMIN_PASSWORD") or getpass.getpass("Password (min 12 chars): ")
                if len(pw) < 12:
                    sys.exit("Password must be at least 12 characters")
                user = create_user_with_org(db, email, args.name, pw, verified=True)
            user.is_admin = True
            db.commit()
            print(f"{email} is an instance admin. Turn on two-factor in Settings after signing in.")
        elif args.cmd == "seed-demo":
            from .seed import seed_demo
            print(seed_demo(db))
        elif args.cmd == "seed-demo-ai":
            from .seed import attach_demo_ai
            print(f"Attached AI notes to {attach_demo_ai(db)} demo findings")
        elif args.cmd == "sync-kev":
            from .enrich import sync_kev
            print(f"KEV entries: {sync_kev(db)}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
