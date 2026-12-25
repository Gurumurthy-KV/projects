import hashlib
import hmac
import logging
import secrets
from functools import wraps

import bcrypt
from flask import abort, current_app, flash, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

from database.db import get_db


PASSWORD_HASH_METHOD = "pbkdf2:sha256:600000"


def current_user():
    user_id = session.get("user_id")
    if not user_id:
        return None
    return get_db().execute(
        """SELECT id, name, email, phone, role, active FROM users
           WHERE id=? AND active=1
             AND (role!='admin' OR email=? COLLATE NOCASE)""",
        (user_id, current_app.config["ADMIN_EMAIL"]),
    ).fetchone()


def csrf_token():
    if "_csrf_token" not in session:
        session["_csrf_token"] = secrets.token_hex(32)
    return session["_csrf_token"]


def login_required(role=None):
    def decorator(view):
        @wraps(view)
        def wrapped(*args, **kwargs):
            user = current_user()
            if not user:
                flash("Please log in to continue.", "error")
                return redirect(url_for("login", next=request.path))
            if role and user["role"] != role:
                abort(403)
            return view(*args, **kwargs)

        return wrapped

    return decorator


def dashboard_url(role=None):
    user = current_user()
    chosen_role = role or (user["role"] if user else "")
    endpoint = {
        "admin": "admin_dashboard",
        "doctor": "doctor_dashboard",
        "owner": "owner_dashboard",
    }.get(chosen_role)
    if not endpoint:
        abort(403)
    return url_for(endpoint)


def validate_registration(name, email, phone, password, confirm_password, role):
    import re

    errors = []
    if len(name) < 2 or len(name) > 100:
        errors.append("Enter a name between 2 and 100 characters.")
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        errors.append("Enter a valid email address.")
    if len(phone) < 7 or len(phone) > 30:
        errors.append("Enter a valid phone number.")
    if (
        len(password) < 8
        or len(password) > 128
        or not re.search(r"[A-Za-z]", password)
        or not re.search(r"\d", password)
    ):
        errors.append("Use a password of 8 to 128 characters with a letter and a number.")
    if password != confirm_password:
        errors.append("The passwords do not match.")
    if role not in {"", "owner"}:
        errors.append("Public registration is limited to Owner accounts.")
    return errors


def verify_and_upgrade_password(user, password):
    stored = user["password_hash"]
    if stored.startswith(("$2a$", "$2b$", "$2y$")):
        try:
            valid = bcrypt.checkpw(password.encode("utf-8"), stored.encode("utf-8"))
        except (ValueError, TypeError):
            valid = False
        if valid:
            get_db().execute(
                "UPDATE users SET password_hash=? WHERE id=?",
                (hash_password(password), user["id"]),
            )
            get_db().commit()
        return valid
    if stored.startswith("scrypt:"):
        try:
            method, salt, expected = stored.split("$", 2)
            _, n, r, p = method.split(":")
            n, r, p = int(n), int(r), int(p)
            if (
                n < 2
                or n > 1_048_576
                or n & (n - 1)
                or r < 1
                or r > 32
                or p < 1
                or p > 16
            ):
                return False
            actual = hashlib.scrypt(
                password.encode("utf-8"),
                salt=salt.encode("utf-8"),
                n=n,
                r=r,
                p=p,
                maxmem=256 * 1024 * 1024,
            ).hex()
            return hmac.compare_digest(actual, expected)
        except (ValueError, TypeError):
            logging.getLogger(__name__).warning(
                "Could not verify an existing scrypt password hash."
            )
            return False
    try:
        return check_password_hash(stored, password)
    except (ValueError, TypeError):
        logging.getLogger(__name__).warning("Could not verify a stored password hash.")
        return False


def hash_password(password):
    return generate_password_hash(password, method=PASSWORD_HASH_METHOD)
