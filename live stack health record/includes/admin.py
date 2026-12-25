import re

from flask import request

def validate_user_profile(name, email, phone, role):
    errors = []
    if len(name) < 2 or len(name) > 100:
        errors.append("Enter a name between 2 and 100 characters.")
    if len(email) > 254 or not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        errors.append("Enter a valid email address.")
    if len(phone) < 7 or len(phone) > 30:
        errors.append("Enter a valid phone number.")
    if role not in {"admin", "owner", "doctor"}:
        errors.append("Select a valid account role.")
    return errors


def admin_user_form_values():
    name = request.form.get("name", "").strip()
    email = request.form.get("email", "").strip().lower()
    phone = request.form.get("phone", "").strip()
    password = request.form.get("password", "")
    role = "doctor"
    errors = validate_user_profile(name, email, phone, role)
    if (
        len(password) < 8
        or len(password) > 128
        or not re.search(r"[A-Za-z]", password)
        or not re.search(r"\d", password)
    ):
        errors.append("Use a password of 8 to 128 characters with a letter and a number.")
    return (name, email, phone, password), errors
