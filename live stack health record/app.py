import csv
import getpass
import hmac
import io
import json
import logging
import math
import os
import re
import sqlite3
from datetime import date
from pathlib import Path

import click
from flask import (
    Flask,
    abort,
    current_app,
    flash,
    make_response,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from config import Config, ROOT
from database.db import get_db, init_app as init_db_app, init_db
from includes.admin import admin_user_form_values, validate_user_profile
from includes.auth import (
    csrf_token,
    current_user,
    dashboard_url,
    hash_password,
    login_required,
    validate_registration,
    verify_and_upgrade_password,
)
from includes.doctor import (
    can_access_animal,
    deactivate_doctor_assignments,
    set_animal_doctor,
)
from includes.owner import get_owned_animal, owns_animal


def create_app(test_config=None):
    app = Flask(
        __name__,
        template_folder=str(ROOT / "templates"),
        static_folder=str(ROOT / "assets"),
    )
    app.config.from_object(Config)
    if test_config:
        app.config.update(test_config)
    if not os.environ.get("LIVESTOCK_SECRET_KEY") and not app.testing:
        app.logger.warning(
            "Using an ephemeral secret key; set LIVESTOCK_SECRET_KEY for persistent sessions."
        )

    Path(app.config["DATABASE"]).parent.mkdir(parents=True, exist_ok=True)
    init_db_app(app)
    with app.app_context():
        initialize_database()
        if not app.testing:
            provision_bootstrap_admin()

    @app.before_request
    def protect_forms():
        if request.method == "POST":
            submitted = request.form.get("csrf_token", "")
            expected = session.get("_csrf_token", "")
            if not expected or not hmac.compare_digest(submitted, expected):
                abort(400, description="Your form session expired. Reload the page and try again.")

    @app.context_processor
    def inject_template_values():
        return {
            "current_user": current_user(),
            "csrf_token": csrf_token,
            "today": date.today().isoformat(),
            "display_date": date.today().strftime("%A, %d %B %Y"),
            "current_endpoint": request.endpoint,
        }

    @app.after_request
    def set_security_headers(response):
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
        response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; img-src 'self' https://images.unsplash.com; "
            "style-src 'self'; script-src 'self'; form-action 'self'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'self'",
        )
        return response

    @app.get("/")
    @app.get("/index.html")
    def home():
        return render_template("index.html")

    @app.route("/login.html", methods=["GET", "POST"])
    @app.route("/login", methods=["GET", "POST"])
    def login():
        if current_user():
            return redirect(dashboard_url())
        if request.method == "POST":
            email = request.form.get("email", "").strip().lower()
            password = request.form.get("password", "")
            role = request.form.get("role", "")
            user = get_db().execute(
                "SELECT * FROM users WHERE email = ? AND active = 1", (email,)
            ).fetchone()
            valid_password = user and verify_and_upgrade_password(user, password)
            is_authorized_admin = (
                user is not None
                and user["role"] == "admin"
                and user["email"].casefold()
                == current_app.config["ADMIN_EMAIL"].casefold()
            )
            if (
                not user
                or not valid_password
                or user["role"] != role
                or (user["role"] == "admin" and not is_authorized_admin)
            ):
                flash("Email, password, or account type is incorrect.", "error")
            else:
                session.clear()
                session["user_id"] = user["id"]
                session.permanent = bool(request.form.get("remember"))
                csrf_token()
                flash("Welcome back!", "success")
                return redirect(dashboard_url(user["role"]))
        return render_template("login.html")

    @app.route("/register.html", methods=["GET", "POST"])
    @app.route("/register", methods=["GET", "POST"])
    def register():
        if current_user():
            return redirect(dashboard_url())
        if request.method == "POST":
            name = request.form.get("name", "").strip()
            email = request.form.get("email", "").strip().lower()
            phone = request.form.get("phone", "").strip()
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")
            submitted_role = request.form.get("role", "")
            role = "owner"
            errors = validate_registration(
                name, email, phone, password, confirm_password, submitted_role
            )
            if errors:
                for error in errors:
                    flash(error, "error")
            else:
                try:
                    cursor = get_db().execute(
                        """INSERT INTO users (name, email, phone, password_hash, role)
                           VALUES (?, ?, ?, ?, ?)""",
                        (name, email, phone, hash_password(password), role),
                    )
                    get_db().commit()
                except sqlite3.IntegrityError:
                    get_db().rollback()
                    flash("An account with that email already exists.", "error")
                else:
                    session.clear()
                    session["user_id"] = cursor.lastrowid
                    csrf_token()
                    flash("Your account is ready.", "success")
                    return redirect(dashboard_url(role))
        return render_template("register.html")

    @app.post("/logout")
    def logout():
        session.clear()
        flash("You have been logged out.", "success")
        return redirect(url_for("login"))

    @app.route("/profile", methods=["GET", "POST"])
    @app.route("/profile.html", methods=["GET", "POST"])
    @login_required()
    def profile_page():
        if request.method == "POST":
            subject = request.form.get("subject", "").strip()
            message = request.form.get("message", "").strip()
            if not subject or not message:
                flash("Enter both a subject and message.", "error")
                return redirect(url_for("profile_page"))
            if len(subject) > 150 or len(message) > 4000:
                flash("The subject or message is too long.", "error")
                return redirect(url_for("profile_page"))
            user = current_user()
            try:
                get_db().execute(
                    """INSERT INTO administrator_messages
                       (user_id, name, email, account_type, subject, message)
                       VALUES (?, ?, ?, ?, ?, ?)""",
                    (user["id"], user["name"], user["email"], user["role"], subject, message),
                )
                get_db().commit()
            except sqlite3.Error:
                get_db().rollback()
                current_app.logger.exception("Unable to save administrator contact message.")
                flash("Your message could not be saved. Please try again.", "error")
                return redirect(url_for("profile_page"))
            flash("Your message has been sent to the administrator.", "success")
            return redirect(url_for("profile_page"))
        return render_template("profile.html")

    @app.post("/contact-administrator")
    @login_required()
    def contact_administrator():
        return profile_page()

    @app.get("/admin-dashboard")
    @app.get("/admin-dashboard.html")
    @login_required("admin")
    def admin_dashboard():
        db = get_db()
        user_search = request.args.get("q", "").strip()
        user_status = request.args.get("status", "").strip()
        user_filters = ["role='doctor'"]
        user_params = []
        if user_search:
            user_filters.append("(name LIKE ? OR email LIKE ? OR phone LIKE ?)")
            user_params.extend([f"%{user_search}%"] * 3)
        if user_status in {"active", "inactive"}:
            user_filters.append("active=?")
            user_params.append(int(user_status == "active"))
        user_where = f"WHERE {' AND '.join(user_filters)}" if user_filters else ""
        users = db.execute(
            """SELECT id, name, email, phone, role, active, created_at
               FROM users """ + user_where + " ORDER BY role, name COLLATE NOCASE",
            tuple(user_params),
        ).fetchall()
        user_counts = db.execute(
            """SELECT COUNT(*) AS users,
                      SUM(CASE WHEN role='owner' THEN 1 ELSE 0 END) AS owners,
                      SUM(CASE WHEN role='doctor' THEN 1 ELSE 0 END) AS doctors
               FROM users"""
        ).fetchone()
        animals = db.execute(
            """SELECT a.id, a.animal_id, a.name, u.name AS owner_name,
                      a.assigned_doctor_id, d.name AS doctor_name
               FROM animals a JOIN users u ON u.id=a.owner_id
               LEFT JOIN users d ON d.id=a.assigned_doctor_id
               ORDER BY a.animal_id"""
        ).fetchall()
        doctors = active_doctors()
        counts = {
            "users": user_counts["users"],
            "owners": user_counts["owners"],
            "doctors": user_counts["doctors"],
            "animals": len(animals),
        }
        stats = dashboard_stats()
        recent_animals = db.execute(
            """SELECT a.animal_id, a.name, a.animal_type, a.registration_date,
                      o.name AS owner_name
               FROM animals a JOIN users o ON o.id=a.owner_id
               ORDER BY a.registration_date DESC, a.id DESC LIMIT 5"""
        ).fetchall()
        recent_records = list_health_records(limit=5)
        reminders = vaccination_reminders()
        requests = db.execute(
            """SELECT r.id, r.status, r.created_at, a.animal_id AS tag,
                      a.name AS animal_name, o.name AS owner_name, d.name AS doctor_name
               FROM doctor_requests r JOIN animals a ON a.id=r.animal_id
               JOIN users o ON o.id=r.owner_id JOIN users d ON d.id=r.doctor_id
               ORDER BY CASE r.status WHEN 'pending' THEN 0 ELSE 1 END, r.created_at DESC"""
        ).fetchall()
        administrator_messages = db.execute(
            """SELECT id, name, email, account_type, subject, message, status, created_at
               FROM administrator_messages
               ORDER BY created_at DESC, id DESC"""
        ).fetchall()
        unread_messages = sum(message["status"] == "unread" for message in administrator_messages)
        return render_template("admin-dashboard.html", users=users, animals=animals,
                               doctors=doctors, counts=counts, doctor_requests=requests,
                               stats=stats, recent_animals=recent_animals,
                               recent_records=recent_records, reminders=reminders,
                               user_search=user_search, selected_status=user_status,
                               administrator_messages=administrator_messages,
                               unread_messages=unread_messages)

    @app.post("/admin/messages/<int:message_pk>/status")
    @login_required("admin")
    def update_administrator_message_status(message_pk):
        status = request.form.get("status", "")
        if status not in {"read", "unread"}:
            abort(400, description="Select a valid message status.")
        cursor = get_db().execute(
            "UPDATE administrator_messages SET status=? WHERE id=?",
            (status, message_pk),
        )
        if cursor.rowcount == 0:
            abort(404)
        get_db().commit()
        flash("Message marked as " + status + ".", "success")
        return redirect(url_for("admin_dashboard") + "#administrator-messages")

    @app.post("/admin/users/create")
    @login_required("admin")
    def admin_create_user():
        values, errors = admin_user_form_values()
        if errors:
            return form_error("admin_dashboard", errors)
        name, email, phone, password = values
        try:
            create_user(name, email, phone, password, "doctor")
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            flash("An account with that email already exists.", "error")
            return redirect(url_for("admin_dashboard"))
        flash("Doctor account created.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.post("/admin/users/<int:user_pk>/update")
    @login_required("admin")
    def admin_update_user(user_pk):
        target = get_db().execute("SELECT * FROM users WHERE id=?", (user_pk,)).fetchone()
        if not target:
            abort(404)
        if target["role"] != "doctor":
            abort(404)
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        phone = request.form.get("phone", "").strip()
        active = request.form.get("active", "") == "1"
        errors = validate_user_profile(name, email, phone, "doctor")
        password = request.form.get("password", "")
        if password and (
            len(password) < 8 or len(password) > 128
            or not re.search(r"[A-Za-z]", password) or not re.search(r"\d", password)
        ):
            errors.append("A replacement password must be 8 to 128 characters with a letter and a number.")
        if errors:
            return form_error("admin_dashboard", errors)
        try:
            get_db().execute(
                """UPDATE users SET name=?, email=?, phone=?, active=?,
                   password_hash=CASE WHEN ?='' THEN password_hash ELSE ? END WHERE id=?""",
                (name, email, phone, int(active), password,
                 hash_password(password) if password else "", user_pk),
            )
            if target["role"] == "doctor" and not active:
                deactivate_doctor_assignments(user_pk)
                get_db().execute(
                    """UPDATE doctor_requests SET status='cancelled', updated_at=datetime('now')
                       WHERE doctor_id=? AND status='pending'""",
                    (user_pk,),
                )
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            flash("That email address is already in use.", "error")
            return redirect(url_for("admin_dashboard"))
        flash("Account updated.", "success")
        return redirect(url_for("admin_dashboard"))

    @app.post("/admin/animals/<int:animal_pk>/assign-doctor")
    @login_required("admin")
    def admin_assign_doctor(animal_pk):
        return assign_doctor(animal_pk, "admin_dashboard")

    @app.post("/animals/<int:animal_pk>/assign-doctor")
    @login_required("owner")
    def owner_assign_doctor(animal_pk):
        return assign_doctor(animal_pk, "animals_page", owner_id=current_user()["id"])

    @app.post("/animals/<int:animal_pk>/request-doctor")
    @login_required("owner")
    def owner_request_doctor(animal_pk):
        animal = get_owned_animal(animal_pk, current_user()["id"])
        if not animal:
            abort(404)
        doctor_id = valid_active_doctor_id(request.form.get("doctor_id", ""))
        if not doctor_id:
            abort(400, description="Select an active doctor.")
        pending = get_db().execute(
            "SELECT id FROM doctor_requests WHERE animal_id=? AND status='pending'",
            (animal_pk,),
        ).fetchone()
        if pending:
            flash("This animal already has a pending doctor request.", "error")
            return redirect(url_for("animals_page"))
        try:
            get_db().execute(
                """INSERT INTO doctor_requests (animal_id, owner_id, doctor_id)
                   VALUES (?, ?, ?)""",
                (animal_pk, current_user()["id"], doctor_id),
            )
        except sqlite3.IntegrityError:
            get_db().rollback()
            flash("A doctor request is already pending for this animal.", "error")
            return redirect(url_for("animals_page"))
        get_db().commit()
        flash("Doctor request sent.", "success")
        return redirect(url_for("animals_page"))

    @app.post("/doctor/requests/<int:request_pk>/<decision>")
    @login_required("doctor")
    def doctor_request_decision(request_pk, decision):
        if decision not in {"accept", "decline"}:
            abort(404)
        doctor_id = current_user()["id"]
        row = get_db().execute(
            """SELECT id, animal_id, status FROM doctor_requests
               WHERE id=? AND doctor_id=?""", (request_pk, doctor_id)
        ).fetchone()
        if not row or row["status"] != "pending":
            abort(404)
        new_status = "accepted" if decision == "accept" else "declined"
        db = get_db()
        cursor = db.execute(
            """UPDATE doctor_requests SET status=?, updated_at=datetime('now')
               WHERE id=? AND doctor_id=? AND status='pending'""",
            (new_status, request_pk, doctor_id),
        )
        if cursor.rowcount != 1:
            db.rollback()
            abort(404)
        if decision == "accept":
            if not set_animal_doctor(row["animal_id"], doctor_id, doctor_id):
                db.rollback()
                abort(404)
            db.execute(
                """UPDATE doctor_requests SET status='cancelled', updated_at=datetime('now')
                   WHERE animal_id=? AND id<>? AND status='pending'""",
                (row["animal_id"], request_pk),
            )
        db.commit()
        flash("Doctor request " + ("accepted." if decision == "accept" else "declined."),
              "success")
        return redirect(url_for("doctor_dashboard"))

    @app.get("/owner-dashboard")
    @app.get("/owner-dashboard.html")
    @login_required("owner")
    def owner_dashboard():
        user = current_user()
        db = get_db()
        stats = dashboard_stats(user["id"])
        reminders = vaccination_reminders()
        recent_records = db.execute(
            """SELECT h.*, a.animal_id AS tag, a.name AS animal_name, d.name AS doctor_name
               FROM health_records h
               JOIN animals a ON a.id = h.animal_id
               JOIN users d ON d.id = h.doctor_id
               WHERE a.owner_id = ? ORDER BY h.record_date DESC, h.id DESC LIMIT 5""",
            (user["id"],),
        ).fetchall()
        recent_animals = db.execute(
            """SELECT a.animal_id, a.name, a.animal_type, a.health_status,
                      a.registration_date, d.name AS doctor_name
               FROM animals a LEFT JOIN users d ON d.id=a.assigned_doctor_id
               WHERE a.owner_id=?
               ORDER BY a.registration_date DESC, a.id DESC LIMIT 5""",
            (user["id"],),
        ).fetchall()
        return render_template(
            "owner-dashboard.html", stats=stats, recent_records=recent_records,
            reminders=reminders, recent_animals=recent_animals,
        )

    @app.get("/doctor-dashboard")
    @app.get("/doctor-dashboard.html")
    @login_required("doctor")
    def doctor_dashboard():
        db = get_db()
        stats = dashboard_stats(doctor_id=current_user()["id"])
        term = request.args.get("q", "").strip()
        animals = search_animals(term)
        reminders = vaccination_reminders()
        recent_records = list_health_records(limit=5)
        requests = db.execute(
            """SELECT r.id, r.created_at, a.animal_id AS tag, a.name AS animal_name,
                      o.name AS owner_name
               FROM doctor_requests r JOIN animals a ON a.id=r.animal_id
               JOIN users o ON o.id=r.owner_id
               WHERE r.doctor_id=? AND r.status='pending'
               ORDER BY r.created_at""", (current_user()["id"],)
        ).fetchall()
        return render_template(
            "doctor-dashboard.html", stats=stats, animals=animals[:8],
            reminders=reminders, requests=requests, search_term=term,
            recent_records=recent_records,
        )

    @app.get("/animals")
    @app.get("/animals.html")
    @login_required()
    def animals_page():
        term = request.args.get("q", "").strip()
        status = request.args.get("status", "").strip()
        animal_type = request.args.get("type", "").strip()
        animals = search_animals(term, status=status, animal_type=animal_type)
        edit_id = request.args.get("edit", type=int)
        editing = get_animal(edit_id) if edit_id else None
        if edit_id and (not editing or not can_manage_animal(editing)):
            abort(404)
        return render_template(
            "animals.html", animals=animals, search_term=term,
            selected_status=status, selected_type=animal_type, editing=editing,
            doctors=active_doctors(),
            doctor_requests=doctor_request_status_by_animal(
                row["id"] for row in animals
            ),
        )

    @app.get("/animals/<int:animal_pk>")
    @login_required()
    def animal_details_page(animal_pk):
        animal = get_animal(animal_pk)
        if not animal or not can_manage_animal(animal):
            abort(404)
        db = get_db()
        health_records = db.execute(
            """SELECT h.*, d.name AS doctor_name FROM health_records h
               JOIN users d ON d.id=h.doctor_id
               WHERE h.animal_id=? ORDER BY h.record_date DESC, h.id DESC""",
            (animal_pk,),
        ).fetchall()
        vaccinations = db.execute(
            """SELECT v.*, d.name AS doctor_name FROM vaccinations v
               JOIN users d ON d.id=v.doctor_id
               WHERE v.animal_id=? ORDER BY COALESCE(v.next_date, v.vaccination_date) DESC,
               v.id DESC""",
            (animal_pk,),
        ).fetchall()
        doctor = db.execute(
            "SELECT name, email FROM users WHERE id=?",
            (animal["assigned_doctor_id"],),
        ).fetchone() if animal["assigned_doctor_id"] else None
        return render_template(
            "animal-details.html",
            animal=animal,
            doctor=doctor,
            health_records=health_records,
            vaccinations=vaccinations,
        )

    @app.post("/animals/create")
    @login_required("owner")
    def create_animal():
        values, errors = animal_form_values()
        if errors:
            return form_error("animals_page", errors)
        try:
            get_db().execute(
                """INSERT INTO animals
                   (animal_id, name, animal_type, breed, age, gender, weight,
                    health_status, details, owner_id)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (*values, current_user()["id"]),
            )
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            flash("That animal ID is already registered.", "error")
            return redirect(url_for("animals_page"))
        flash("Animal added successfully.", "success")
        return redirect(url_for("animals_page"))

    @app.post("/animals/<int:animal_pk>/update")
    @login_required("owner")
    def update_animal(animal_pk):
        animal = get_animal(animal_pk)
        if not animal or not can_manage_animal(animal):
            abort(404)
        values, errors = animal_form_values()
        if errors:
            return form_error("animals_page", errors)
        try:
            get_db().execute(
                """UPDATE animals SET animal_id=?, name=?, animal_type=?, breed=?, age=?,
                   gender=?, weight=?, health_status=?, details=? WHERE id=? AND owner_id=?""",
                (*values, animal_pk, current_user()["id"]),
            )
            get_db().commit()
        except sqlite3.IntegrityError:
            get_db().rollback()
            flash("That animal ID is already in use.", "error")
            return redirect(url_for("animals_page", edit=animal_pk))
        flash("Animal details updated.", "success")
        return redirect(url_for("animals_page"))

    @app.post("/animals/<int:animal_pk>/delete")
    @login_required("owner")
    def delete_animal(animal_pk):
        animal = get_animal(animal_pk)
        if not animal or not can_manage_animal(animal):
            abort(404)
        get_db().execute("DELETE FROM animals WHERE id = ?", (animal_pk,))
        get_db().commit()
        flash("Animal and its linked records were deleted.", "success")
        return redirect(url_for("animals_page"))

    @app.post("/animals/<int:animal_pk>/status")
    @login_required("doctor")
    def update_animal_status(animal_pk):
        animal = get_db().execute(
            "SELECT id FROM animals WHERE id=? AND assigned_doctor_id=?",
            (animal_pk, current_user()["id"]),
        ).fetchone()
        if not animal:
            abort(404)
        status = request.form.get("health_status", "")
        if status not in {"Healthy", "Sick"}:
            abort(400, description="Select a valid animal health status.")
        cursor = get_db().execute(
            "UPDATE animals SET health_status = ? WHERE id = ?", (status, animal_pk)
        )
        if cursor.rowcount == 0:
            abort(404)
        get_db().commit()
        flash("Animal health status updated.", "success")
        return redirect(request.referrer or url_for("animals_page"))

    @app.get("/health-records")
    @app.get("/health-records.html")
    @login_required()
    def health_records_page():
        records = list_health_records(request.args.get("q", "").strip())
        animals = available_animals()
        return render_template("health-records.html", records=records, animals=animals,
                               search_term=request.args.get("q", "").strip())

    @app.post("/health-records/create")
    @login_required("doctor")
    def create_health_record():
        values, errors = health_form_values()
        if errors:
            return form_error("health_records_page", errors)
        get_db().execute(
            """INSERT INTO health_records
               (animal_id, doctor_id, record_date, symptoms, diagnosis, treatment, medicines, notes)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (values[0], current_user()["id"], *values[1:]),
        )
        get_db().commit()
        flash("Health record added.", "success")
        return redirect(url_for("health_records_page"))

    @app.post("/health-records/<int:record_pk>/update")
    @login_required("doctor")
    def update_health_record(record_pk):
        record = get_db().execute(
            """SELECT h.id FROM health_records h JOIN animals a ON a.id=h.animal_id
               WHERE h.id=? AND h.doctor_id=? AND a.assigned_doctor_id=?""",
            (record_pk, current_user()["id"], current_user()["id"]),
        ).fetchone()
        if not record:
            abort(404)
        values, errors = health_form_values()
        if errors:
            return form_error("health_records_page", errors)
        get_db().execute(
            """UPDATE health_records SET animal_id=?, record_date=?, symptoms=?, diagnosis=?,
               treatment=?, medicines=?, notes=? WHERE id=?""",
            (*values, record_pk),
        )
        get_db().commit()
        flash("Health record updated.", "success")
        return redirect(url_for("health_records_page"))

    @app.post("/health-records/<int:record_pk>/delete")
    @login_required("doctor")
    def delete_health_record(record_pk):
        cursor = get_db().execute(
            """DELETE FROM health_records WHERE id=? AND doctor_id=?
               AND EXISTS (SELECT 1 FROM animals a
                           WHERE a.id=health_records.animal_id
                             AND a.assigned_doctor_id=?)""",
            (record_pk, current_user()["id"], current_user()["id"]),
        )
        if cursor.rowcount == 0:
            abort(404)
        get_db().commit()
        flash("Health record deleted.", "success")
        return redirect(url_for("health_records_page"))

    @app.get("/vaccinations")
    @app.get("/vaccinations.html")
    @login_required()
    def vaccinations_page():
        vaccinations = list_vaccinations(request.args.get("q", "").strip())
        animals = available_animals()
        reminders = vaccination_reminders(limit=None)
        return render_template("vaccinations.html", vaccinations=vaccinations, animals=animals,
                               reminders=reminders,
                               search_term=request.args.get("q", "").strip())

    @app.post("/vaccinations/create")
    @login_required("doctor")
    def create_vaccination():
        values, errors = vaccination_form_values()
        if errors:
            return form_error("vaccinations_page", errors)
        get_db().execute(
            """INSERT INTO vaccinations
               (animal_id, doctor_id, vaccine_name, vaccination_date, next_date, status, remarks)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (values[0], current_user()["id"], *values[1:]),
        )
        get_db().commit()
        flash("Vaccination saved.", "success")
        return redirect(url_for("vaccinations_page"))

    @app.post("/vaccinations/<int:vaccination_pk>/update")
    @login_required("doctor")
    def update_vaccination(vaccination_pk):
        existing = get_db().execute(
            """SELECT v.id FROM vaccinations v JOIN animals a ON a.id=v.animal_id
               WHERE v.id=? AND v.doctor_id=? AND a.assigned_doctor_id=?""",
            (vaccination_pk, current_user()["id"], current_user()["id"]),
        ).fetchone()
        if not existing:
            abort(404)
        values, errors = vaccination_form_values()
        if errors:
            return form_error("vaccinations_page", errors)
        get_db().execute(
            """UPDATE vaccinations SET animal_id=?, vaccine_name=?, vaccination_date=?,
               next_date=?, status=?, remarks=? WHERE id=? AND doctor_id=?
               AND EXISTS (SELECT 1 FROM animals a
                           WHERE a.id=vaccinations.animal_id
                             AND a.assigned_doctor_id=?)""",
            (*values, vaccination_pk, current_user()["id"], current_user()["id"]),
        )
        get_db().commit()
        flash("Vaccination updated.", "success")
        return redirect(url_for("vaccinations_page"))

    @app.post("/vaccinations/<int:vaccination_pk>/delete")
    @login_required("doctor")
    def delete_vaccination(vaccination_pk):
        cursor = get_db().execute(
            """DELETE FROM vaccinations WHERE id=? AND doctor_id=?
               AND EXISTS (SELECT 1 FROM animals a
                           WHERE a.id=vaccinations.animal_id
                             AND a.assigned_doctor_id=?)""",
            (vaccination_pk, current_user()["id"], current_user()["id"]),
        )
        if cursor.rowcount == 0:
            abort(404)
        get_db().commit()
        flash("Vaccination deleted.", "success")
        return redirect(url_for("vaccinations_page"))

    @app.get("/reports")
    @app.get("/reports.html")
    @login_required()
    def reports_page():
        user = current_user()
        stats = dashboard_stats(
            owner_id=user["id"] if user["role"] == "owner" else None,
            doctor_id=user["id"] if user["role"] == "doctor" else None,
        )
        health = list_health_records(request.args.get("q", "").strip(), limit=100)
        vaccinations = list_vaccinations(request.args.get("q", "").strip(), limit=100)
        reminders = vaccination_reminders(limit=None)
        return render_template("reports.html", stats=stats, health_records=health,
                               vaccinations=vaccinations,
                               upcoming=reminders["upcoming"],
                               overdue=reminders["overdue"],
                               search_term=request.args.get("q", "").strip())

    @app.get("/reports.csv")
    @login_required()
    def download_report():
        user = current_user()
        rows = list_vaccinations(
            request.args.get("q", "").strip(),
            owner_id=user["id"] if user["role"] == "owner" else None,
        )
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["Animal ID", "Animal", "Vaccine", "Vaccination date", "Next due", "Status", "Doctor"])
        writer.writerows(
            (safe_csv_value(value) for value in
             (row["tag"], row["animal_name"], row["vaccine_name"],
              row["vaccination_date"], row["next_date"] or "", row["status"], row["doctor_name"]))
            for row in rows
        )
        response = make_response("\ufeff" + output.getvalue())
        response.headers["Content-Type"] = "text/csv; charset=utf-8"
        response.headers["Content-Disposition"] = "attachment; filename=livestock-report.csv"
        return response

    @app.errorhandler(400)
    def bad_request(error):
        return render_template("error.html", code=400, message=error.description), 400

    @app.errorhandler(403)
    def forbidden(_error):
        return render_template("error.html", code=403, message="You do not have permission to access this page."), 403

    @app.errorhandler(404)
    def not_found(_error):
        return render_template("error.html", code=404, message="The requested page or record was not found."), 404

    @app.cli.command("create-admin")
    def create_admin_command():
        """Create or reset the authorized administrator account securely."""
        name = input("Administrator name: ").strip()
        email = current_app.config["ADMIN_EMAIL"]
        phone = input("Phone number: ").strip()
        password = getpass.getpass("Password: ")
        confirmation = getpass.getpass("Confirm password: ")
        errors = validate_registration(name, email, phone, password, confirmation, "owner")
        if errors:
            raise click.ClickException("\n".join(errors))
        save_authorized_admin(name, phone, password)
        click.echo("Authorized administrator account configured.")

    return app


def initialize_database():
    db = get_db()
    init_db()
    migrate_schema(db)
    if (
        not current_app.testing
        and os.environ.get("LIVESTOCK_SKIP_LEGACY_IMPORT") != "1"
    ):
        migrate_legacy_users(db)
    db.commit()


def provision_bootstrap_admin():
    email = current_app.config["ADMIN_EMAIL"].strip().lower()
    configured_email = os.environ.get("LIVESTOCK_ADMIN_EMAIL", email).strip().lower()
    if configured_email != email:
        raise RuntimeError(
            "LIVESTOCK_ADMIN_EMAIL must match the configured administrator email."
        )
    password = os.environ.get("LIVESTOCK_ADMIN_PASSWORD", "")
    if password:
        name = os.environ.get("LIVESTOCK_ADMIN_NAME", "System Administrator").strip()
        phone = os.environ.get("LIVESTOCK_ADMIN_PHONE", "Not provided").strip()
        errors = validate_registration(name, email, phone, password, password, "owner")
        if errors:
            raise RuntimeError(
                "Invalid bootstrap administrator details: " + "; ".join(errors)
            )
        save_authorized_admin(name, phone, password)
        current_app.logger.info("Configured the authorized administrator from environment settings.")
        return
    db = get_db()
    existing = db.execute(
        "SELECT id, role FROM users WHERE email=? COLLATE NOCASE", (email,)
    ).fetchone()
    db.execute(
        "UPDATE users SET active=0 WHERE role='admin' AND email<>? COLLATE NOCASE",
        (email,),
    )
    if existing and existing["role"] == "admin":
        db.execute("UPDATE users SET active=1 WHERE id=?", (existing["id"],))
    db.commit()


def save_authorized_admin(name, phone, password):
    db = get_db()
    email = current_app.config["ADMIN_EMAIL"].strip().lower()
    existing = db.execute(
        "SELECT id FROM users WHERE email=? COLLATE NOCASE", (email,)
    ).fetchone()
    if existing:
        db.execute(
            """UPDATE users SET name=?, phone=?, password_hash=?, role='admin',
               active=1 WHERE id=?""",
            (name, phone, hash_password(password), existing["id"]),
        )
        admin_id = existing["id"]
    else:
        admin_id = create_user(name, email, phone, password, "admin")
    db.execute(
        "UPDATE users SET active=0 WHERE role='admin' AND id<>?",
        (admin_id,),
    )
    db.commit()


def create_user(name, email, phone, password, role):
    cursor = get_db().execute(
        """INSERT INTO users (name, email, phone, password_hash, role, active)
           VALUES (?, ?, ?, ?, ?, 1)""",
        (name, email, phone, hash_password(password), role),
    )
    return cursor.lastrowid


def active_doctors():
    return get_db().execute(
        """SELECT id, name, email FROM users
           WHERE role='doctor' AND active=1 ORDER BY name COLLATE NOCASE"""
    ).fetchall()


def valid_active_doctor_id(raw_id):
    try:
        doctor_id = int(raw_id)
    except (TypeError, ValueError):
        return None
    row = get_db().execute(
        "SELECT id FROM users WHERE id=? AND role='doctor' AND active=1",
        (doctor_id,),
    ).fetchone()
    return row["id"] if row else None


def doctor_request_status_by_animal(animal_ids):
    animal_ids = list(animal_ids)
    if not animal_ids:
        return {}
    placeholders = ",".join("?" for _ in animal_ids)
    rows = get_db().execute(
        f"""SELECT r.animal_id, r.status, d.name AS doctor_name, r.created_at
            FROM doctor_requests r JOIN users d ON d.id=r.doctor_id
            WHERE r.animal_id IN ({placeholders})
            ORDER BY r.created_at DESC, r.id DESC""",
        animal_ids,
    ).fetchall()
    latest = {}
    for row in rows:
        latest.setdefault(row["animal_id"], row)
    return latest


def assign_doctor(animal_pk, return_endpoint, owner_id=None):
    if owner_id is None:
        animal = get_db().execute(
            "SELECT id FROM animals WHERE id=?", (animal_pk,)
        ).fetchone()
    else:
        animal = get_owned_animal(animal_pk, owner_id)
    if not animal:
        abort(404)
    raw_doctor_id = request.form.get("doctor_id", "").strip()
    doctor_id = None
    if raw_doctor_id:
        doctor_id = valid_active_doctor_id(raw_doctor_id)
        if not doctor_id:
            abort(400, description="Select an active doctor.")
    db = get_db()
    set_animal_doctor(animal_pk, doctor_id, current_user()["id"])
    db.execute(
        """UPDATE doctor_requests SET status='cancelled', updated_at=datetime('now')
           WHERE animal_id=? AND status='pending'""",
        (animal_pk,),
    )
    db.commit()
    flash("Doctor assignment updated.", "success")
    return redirect(url_for(return_endpoint))


def migrate_schema(db):
    db.execute("PRAGMA foreign_keys=OFF")
    try:
        user_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(users)").fetchall()
        }
        user_schema = db.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name='users'"
        ).fetchone()
        if user_schema and "'admin'" not in (user_schema["sql"] or ""):
            active_expression = "active" if "active" in user_columns else "1"
            db.executescript(
                f"""
                BEGIN;
                CREATE TABLE users_migrated (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                    phone TEXT NOT NULL,
                    password_hash TEXT NOT NULL,
                    role TEXT NOT NULL CHECK (role IN ('admin', 'owner', 'doctor')),
                    active INTEGER NOT NULL DEFAULT 1 CHECK (active IN (0, 1)),
                    created_at TEXT NOT NULL DEFAULT (datetime('now'))
                );
                INSERT INTO users_migrated
                    (id, name, email, phone, password_hash, role, active, created_at)
                SELECT id, name, email, phone, password_hash, role,
                       {active_expression}, created_at FROM users;
                DROP TABLE users;
                ALTER TABLE users_migrated RENAME TO users;
                COMMIT;
                """
            )
        elif "active" not in user_columns:
            db.execute(
                "ALTER TABLE users ADD COLUMN active INTEGER NOT NULL DEFAULT 1 "
                "CHECK (active IN (0, 1))"
            )

        animal_columns = {
            row["name"] for row in db.execute("PRAGMA table_info(animals)").fetchall()
        }
        if "assigned_doctor_id" not in animal_columns:
            db.execute(
                """ALTER TABLE animals ADD COLUMN assigned_doctor_id INTEGER
                   REFERENCES users(id) ON DELETE SET NULL"""
            )
        db.execute(
            """CREATE TABLE IF NOT EXISTS doctor_assignments (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                animal_id INTEGER NOT NULL REFERENCES animals(id) ON DELETE CASCADE,
                doctor_id INTEGER NOT NULL REFERENCES users(id),
                assigned_by INTEGER NOT NULL REFERENCES users(id),
                created_at TEXT NOT NULL DEFAULT (datetime('now')),
                ended_at TEXT
            )"""
        )
        db.executescript(
            """
            CREATE INDEX IF NOT EXISTS idx_animals_owner ON animals(owner_id);
            CREATE INDEX IF NOT EXISTS idx_animals_doctor
                ON animals(assigned_doctor_id);
            CREATE INDEX IF NOT EXISTS idx_assignments_animal
                ON doctor_assignments(animal_id);
            CREATE INDEX IF NOT EXISTS idx_assignments_doctor
                ON doctor_assignments(doctor_id);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_one_current_doctor_assignment
                ON doctor_assignments(animal_id) WHERE ended_at IS NULL;
            CREATE TRIGGER IF NOT EXISTS sync_assignment_insert
            AFTER INSERT ON doctor_assignments
            BEGIN
                UPDATE animals SET assigned_doctor_id=NEW.doctor_id
                WHERE id=NEW.animal_id;
            END;
            CREATE TRIGGER IF NOT EXISTS sync_assignment_end
            AFTER UPDATE OF ended_at ON doctor_assignments
            WHEN OLD.ended_at IS NULL AND NEW.ended_at IS NOT NULL
            BEGIN
                UPDATE animals SET assigned_doctor_id=NULL
                WHERE id=NEW.animal_id AND assigned_doctor_id=NEW.doctor_id;
            END;
            CREATE INDEX IF NOT EXISTS idx_health_animal_date
                ON health_records(animal_id, record_date DESC);
            CREATE INDEX IF NOT EXISTS idx_health_doctor
                ON health_records(doctor_id);
            CREATE INDEX IF NOT EXISTS idx_vaccinations_next_date
                ON vaccinations(next_date);
            CREATE INDEX IF NOT EXISTS idx_doctor_requests_doctor_status
                ON doctor_requests(doctor_id, status);
            CREATE UNIQUE INDEX IF NOT EXISTS idx_one_pending_doctor_request
                ON doctor_requests(animal_id) WHERE status='pending';
            """
        )
        db.execute(
            """INSERT INTO doctor_assignments
               (animal_id, doctor_id, assigned_by, created_at)
               SELECT a.id, a.assigned_doctor_id, a.owner_id,
                      COALESCE(a.registration_date, datetime('now'))
               FROM animals a
               WHERE a.assigned_doctor_id IS NOT NULL
                 AND NOT EXISTS (
                     SELECT 1 FROM doctor_assignments da
                     WHERE da.animal_id=a.id AND da.ended_at IS NULL
                 )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS administrator_messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                email TEXT NOT NULL,
                account_type TEXT NOT NULL,
                subject TEXT NOT NULL,
                message TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'unread'
                    CHECK (status IN ('unread', 'read')),
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            )"""
        )
        message_columns = {
            row["name"] for row in db.execute(
                "PRAGMA table_info(administrator_messages)"
            ).fetchall()
        }
        if "status" not in message_columns:
            db.execute(
                """ALTER TABLE administrator_messages
                   ADD COLUMN status TEXT NOT NULL DEFAULT 'unread'
                   CHECK (status IN ('unread', 'read'))"""
            )
    finally:
        db.execute("PRAGMA foreign_keys=ON")
    violations = db.execute("PRAGMA foreign_key_check").fetchall()
    if violations:
        raise RuntimeError("Database migration found invalid foreign-key references.")


def migrate_legacy_users(db):
    marker = db.execute(
        "SELECT value FROM app_meta WHERE key = 'legacy_users_imported'"
    ).fetchone()
    if marker:
        return
    legacy_file = ROOT / "database" / "users.json"
    if legacy_file.exists():
        try:
            legacy_users = json.loads(legacy_file.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            logging.getLogger(__name__).exception("Unable to read legacy user data.")
            raise RuntimeError("The existing database/users.json file could not be imported.") from error
        for user in legacy_users:
            if not isinstance(user, dict):
                continue
            email = str(user.get("email", "")).strip().lower()
            password_hash = str(user.get("password", ""))
            role = user.get("role")
            if not email or not password_hash or role not in {"owner", "doctor"}:
                continue
            db.execute(
                """INSERT OR IGNORE INTO users
                   (name, email, phone, password_hash, role, created_at, active)
                   VALUES (?, ?, ?, ?, ?, COALESCE(?, datetime('now')), 1)""",
                (str(user.get("name", "User")), email, str(user.get("phone", "")),
                 password_hash, role, user.get("created_at")),
            )
    db.execute(
        "INSERT INTO app_meta (key, value) VALUES ('legacy_users_imported', 'yes')"
    )


def dashboard_stats(owner_id=None, doctor_id=None):
    user = current_user()
    if user and user["role"] == "doctor":
        doctor_id = user["id"]
        owner_id = None
    elif user and user["role"] == "owner":
        doctor_id = None
    if user and user["role"] == "admin":
        owner_id = None
        doctor_id = None
    db = get_db()
    filters = []
    args = []
    if owner_id is not None:
        filters.append("owner_id = ?")
        args.append(owner_id)
    if doctor_id is not None:
        filters.append("assigned_doctor_id = ?")
        args.append(doctor_id)
    condition = f"WHERE {' AND '.join(filters)}" if filters else ""
    animal_stats = db.execute(
        f"""SELECT COUNT(*) AS total,
            SUM(CASE WHEN health_status='Healthy' THEN 1 ELSE 0 END) AS healthy,
            SUM(CASE WHEN health_status='Sick' THEN 1 ELSE 0 END) AS sick
            FROM animals {condition}""", tuple(args),
    ).fetchone()
    scope_conditions = []
    vaccination_args = []
    if owner_id is not None:
        scope_conditions.append("a.owner_id = ?")
        vaccination_args.append(owner_id)
    if doctor_id is not None:
        scope_conditions.append("a.assigned_doctor_id = ?")
        vaccination_args.append(doctor_id)
    scope = (
        "JOIN animals a ON a.id = v.animal_id WHERE "
        + " AND ".join(scope_conditions)
        if scope_conditions else ""
    )
    vaccination_count = db.execute(
        f"SELECT COUNT(*) FROM vaccinations v {scope}", tuple(vaccination_args)
    ).fetchone()[0]
    reminder_clauses = ["v.next_date IS NOT NULL"]
    reminder_args = []
    if owner_id is not None:
        reminder_clauses.append("a.owner_id = ?")
        reminder_args.append(owner_id)
    if doctor_id is not None:
        reminder_clauses.append("a.assigned_doctor_id = ?")
        reminder_args.append(doctor_id)
    reminders = db.execute(
        """SELECT
               SUM(CASE WHEN v.next_date >= date('now')
                              AND v.next_date <= date('now', '+30 days')
                        THEN 1 ELSE 0 END) AS upcoming,
               SUM(CASE WHEN v.next_date < date('now')
                        THEN 1 ELSE 0 END) AS overdue
           FROM vaccinations v JOIN animals a ON a.id=v.animal_id
           WHERE """ + " AND ".join(reminder_clauses),
        tuple(reminder_args),
    ).fetchone()
    health_clauses = []
    health_args = []
    if owner_id is not None:
        health_clauses.append("a.owner_id=?")
        health_args.append(owner_id)
    if doctor_id is not None:
        health_clauses.append("a.assigned_doctor_id=?")
        health_args.append(doctor_id)
    health_where = "WHERE " + " AND ".join(health_clauses) if health_clauses else ""
    health_count = db.execute(
        """SELECT COUNT(*) FROM health_records h JOIN animals a ON a.id=h.animal_id """
        + health_where,
        tuple(health_args),
    ).fetchone()[0]
    return {
        "animals": animal_stats["total"] or 0,
        "healthy": animal_stats["healthy"] or 0,
        "sick": animal_stats["sick"] or 0,
        "health_records": health_count,
        "vaccinations": vaccination_count,
        "upcoming": reminders["upcoming"] or 0,
        "overdue": reminders["overdue"] or 0,
    }


def vaccination_reminders(limit=5):
    user = current_user()
    clauses = ["v.next_date IS NOT NULL"]
    params = []
    if user["role"] == "owner":
        clauses.append("a.owner_id = ?")
        params.append(user["id"])
    elif user["role"] == "doctor":
        clauses.append("a.assigned_doctor_id = ?")
        params.append(user["id"])
    where = " AND ".join(clauses)
    limit_clause = " LIMIT ?" if limit is not None else ""

    def select_reminders(date_condition):
        query_params = list(params)
        if limit is not None:
            query_params.append(limit)
        return get_db().execute(
            f"""SELECT v.id, v.vaccine_name, v.vaccination_date, v.next_date,
                       a.animal_id AS tag, a.name AS animal_name, o.name AS owner_name
                FROM vaccinations v JOIN animals a ON a.id=v.animal_id
                JOIN users o ON o.id=a.owner_id
                WHERE {where} AND {date_condition}
                ORDER BY v.next_date ASC, v.id DESC{limit_clause}""",
            query_params,
        ).fetchall()

    return {
        "upcoming": select_reminders(
            "v.next_date >= date('now') AND v.next_date <= date('now', '+30 days')"
        ),
        "overdue": select_reminders("v.next_date < date('now')"),
    }


def search_animals(term="", status="", animal_type=""):
    user = current_user()
    clauses = []
    params = []
    if user["role"] == "owner":
        clauses.append("a.owner_id = ?")
        params.append(user["id"])
    elif user["role"] == "doctor":
        clauses.append("a.assigned_doctor_id = ?")
        params.append(user["id"])
    if term:
        clauses.append(
            "(a.animal_id LIKE ? OR a.name LIKE ? OR a.breed LIKE ? OR a.animal_type LIKE ? OR u.name LIKE ?)"
        )
        params.extend([f"%{term}%"] * 5)
    if status in {"Healthy", "Sick"}:
        clauses.append("a.health_status = ?")
        params.append(status)
    if animal_type:
        clauses.append("a.animal_type = ?")
        params.append(animal_type)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    return get_db().execute(
        f"""SELECT a.*, u.name AS owner_name, u.email AS owner_email
            FROM animals a JOIN users u ON u.id=a.owner_id
            {where} ORDER BY a.registration_date DESC, a.id DESC""",
        params,
    ).fetchall()


def get_animal(animal_pk):
    return get_db().execute(
        """SELECT a.*, u.name AS owner_name FROM animals a
           JOIN users u ON u.id=a.owner_id WHERE a.id=?""", (animal_pk,)
    ).fetchone()


def can_manage_animal(animal):
    user = current_user()
    return (
        (user["role"] == "owner" and owns_animal(animal, user["id"]))
        or (user["role"] == "doctor" and can_access_animal(animal, user["id"]))
        or user["role"] == "admin"
    )


def available_animals():
    user = current_user()
    if user["role"] == "owner":
        clause, params = "WHERE owner_id=?", (user["id"],)
    elif user["role"] == "doctor":
        clause, params = "WHERE assigned_doctor_id=?", (user["id"],)
    else:
        clause, params = "", ()
    return get_db().execute(
        f"SELECT id, animal_id, name FROM animals {clause} ORDER BY animal_id", params
    ).fetchall()


def list_health_records(term="", limit=None):
    user = current_user()
    clauses = []
    params = []
    if user["role"] == "owner":
        clauses.append("a.owner_id = ?")
        params.append(user["id"])
    elif user["role"] == "doctor":
        clauses.append("a.assigned_doctor_id = ?")
        params.append(user["id"])
    if term:
        clauses.append("(a.animal_id LIKE ? OR a.name LIKE ? OR h.diagnosis LIKE ? OR h.symptoms LIKE ?)")
        params.extend([f"%{term}%"] * 4)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    limit_clause = " LIMIT ?" if limit else ""
    if limit:
        params.append(limit)
    return get_db().execute(
        f"""SELECT h.*, a.animal_id AS tag, a.name AS animal_name, d.name AS doctor_name
            FROM health_records h JOIN animals a ON a.id=h.animal_id
            JOIN users d ON d.id=h.doctor_id {where}
            ORDER BY h.record_date DESC, h.id DESC{limit_clause}""", params,
    ).fetchall()


def list_vaccinations(term="", limit=None, owner_id=None):
    user = current_user()
    scope_owner = owner_id if owner_id is not None else (
        user["id"] if user["role"] == "owner" else None
    )
    clauses = []
    params = []
    if scope_owner is not None:
        clauses.append("a.owner_id = ?")
        params.append(scope_owner)
    elif user["role"] == "doctor":
        clauses.append("a.assigned_doctor_id = ?")
        params.append(user["id"])
    if term:
        clauses.append("(a.animal_id LIKE ? OR a.name LIKE ? OR v.vaccine_name LIKE ?)")
        params.extend([f"%{term}%"] * 3)
    where = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    limit_clause = " LIMIT ?" if limit else ""
    if limit:
        params.append(limit)
    return get_db().execute(
        f"""SELECT v.id, v.animal_id, v.doctor_id, v.vaccine_name, v.vaccination_date,
                   v.next_date,
                   CASE WHEN v.next_date <= date('now') THEN 'Due'
                        WHEN v.next_date IS NOT NULL THEN 'Upcoming'
                        ELSE v.status END AS status,
                   v.remarks, v.created_at,
                   a.animal_id AS tag, a.name AS animal_name, d.name AS doctor_name
            FROM vaccinations v JOIN animals a ON a.id=v.animal_id
            JOIN users d ON d.id=v.doctor_id {where}
            ORDER BY COALESCE(v.next_date, v.vaccination_date) DESC, v.id DESC{limit_clause}""",
        params,
    ).fetchall()


def parse_optional_number(name, label):
    raw = request.form.get(name, "").strip()
    if not raw:
        return None, None
    try:
        value = float(raw)
    except ValueError:
        return None, f"{label} must be a number."
    if not math.isfinite(value) or value < 0:
        return None, f"{label} must be a finite, non-negative number."
    return value, None


def animal_form_values():
    values = [
        request.form.get("animal_id", "").strip(),
        request.form.get("name", "").strip(),
        request.form.get("animal_type", "").strip(),
        request.form.get("breed", "").strip(),
    ]
    errors = []
    if not values[0] or len(values[0]) > 50:
        errors.append("Enter an animal ID (maximum 50 characters).")
    if not values[1] or len(values[1]) > 100:
        errors.append("Enter an animal name (maximum 100 characters).")
    if values[2] not in {"Cow", "Buffalo", "Goat", "Sheep", "Other"}:
        errors.append("Select a valid animal type.")
    age, age_error = parse_optional_number("age", "Age")
    weight, weight_error = parse_optional_number("weight", "Weight")
    errors.extend(error for error in (age_error, weight_error) if error)
    if weight is not None and weight == 0:
        errors.append("Weight must be greater than zero.")
    gender = request.form.get("gender", "")
    status = request.form.get("health_status", "Healthy")
    if gender not in {"", "Male", "Female"}:
        errors.append("Select a valid gender.")
    if status not in {"Healthy", "Sick"}:
        errors.append("Select a valid health status.")
    details = request.form.get("details", "").strip()
    if len(details) > 4000 or len(values[3]) > 100:
        errors.append("Breed and additional details exceed the allowed length.")
    return (*values, age, gender, weight, status, details), errors


def health_form_values():
    errors = []
    try:
        animal_pk = int(request.form.get("animal_id", ""))
    except ValueError:
        animal_pk = 0
    animal = get_db().execute(
        "SELECT id, assigned_doctor_id FROM animals WHERE id=?", (animal_pk,)
    ).fetchone()
    if not animal:
        errors.append("Select an existing animal.")
    elif not can_access_animal(animal, current_user()["id"]):
        errors.append("You can only manage health records for animals assigned to you.")
    record_date = request.form.get("record_date", "").strip()
    if not valid_date(record_date):
        errors.append("Enter a valid health record date.")
    elif record_date > date.today().isoformat():
        errors.append("A health record date cannot be in the future.")
    values = [request.form.get(key, "").strip() for key in
              ("symptoms", "diagnosis", "treatment", "medicines", "notes")]
    if not values[0] or not values[1] or not values[2]:
        errors.append("Symptoms, diagnosis, and treatment are required.")
    if len(values[0]) > 2000 or len(values[1]) > 2000 or len(values[2]) > 2000:
        errors.append("Health record fields must be 2,000 characters or fewer.")
    if any(len(value) > 4000 for value in values[3:]):
        errors.append("Medicines and notes must be 4,000 characters or fewer.")
    return (animal_pk, record_date, *values), errors


def vaccination_form_values():
    errors = []
    try:
        animal_pk = int(request.form.get("animal_id", ""))
    except ValueError:
        animal_pk = 0
    animal = get_db().execute(
        "SELECT id, assigned_doctor_id FROM animals WHERE id=?", (animal_pk,)
    ).fetchone()
    if not animal:
        errors.append("Select an existing animal.")
    elif not can_access_animal(animal, current_user()["id"]):
        errors.append("You can only manage vaccinations for animals assigned to you.")
    vaccine = request.form.get("vaccine_name", "").strip()
    vaccination_date = request.form.get("vaccination_date", "").strip()
    next_date = request.form.get("next_date", "").strip()
    status = request.form.get("status", "Given")
    remarks = request.form.get("remarks", "").strip()
    if not vaccine or len(vaccine) > 150:
        errors.append("Enter a vaccine name (maximum 150 characters).")
    if not valid_date(vaccination_date):
        errors.append("Enter a valid vaccination date.")
    elif vaccination_date > date.today().isoformat():
        errors.append("A vaccination date cannot be in the future.")
    if next_date and not valid_date(next_date):
        errors.append("Enter a valid next vaccination date.")
    if next_date and valid_date(vaccination_date) and next_date < vaccination_date:
        errors.append("The next vaccination date cannot be before the vaccination date.")
    if status not in {"Given", "Upcoming", "Due"}:
        errors.append("Select a valid vaccination status.")
    if len(remarks) > 4000:
        errors.append("Remarks must be 4,000 characters or fewer.")
    return (animal_pk, vaccine, vaccination_date, next_date or None, status, remarks), errors


def valid_date(value):
    try:
        parsed_date = date.fromisoformat(value)
        return parsed_date.isoformat() == value
    except (TypeError, ValueError):
        return False


def safe_csv_value(value):
    text = str(value)
    if (
        text.lstrip(" \t\r\n").startswith(("=", "+", "-", "@"))
        or text.startswith(("\t", "\r"))
    ):
        return "'" + text
    return text


def form_error(endpoint, errors):
    for error in errors:
        flash(error, "error")
    return redirect(url_for(endpoint))


app = create_app()


if __name__ == "__main__":
    app.run(debug=os.environ.get("FLASK_DEBUG") == "1")
