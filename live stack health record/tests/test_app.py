import os
import sqlite3
import tempfile
import unittest
from datetime import date, timedelta
from pathlib import Path
from unittest.mock import patch

import bcrypt
from werkzeug.security import check_password_hash, generate_password_hash

# Importing app creates its Flask CLI application, so keep that initialization
# away from the developer's configured database during test collection.
_import_database_dir = tempfile.TemporaryDirectory(prefix="livestock-test-import-")
_configured_database = os.environ.get("LIVESTOCK_DATABASE")
_configured_legacy_import = os.environ.get("LIVESTOCK_SKIP_LEGACY_IMPORT")
_bootstrap_environment = {
    name: os.environ.pop(name, None)
    for name in (
        "LIVESTOCK_ADMIN_EMAIL",
        "LIVESTOCK_ADMIN_PASSWORD",
        "LIVESTOCK_ADMIN_NAME",
        "LIVESTOCK_ADMIN_PHONE",
    )
}
ADMIN_EMAIL = "livestockadmin@gmail.com"
os.environ["LIVESTOCK_DATABASE"] = str(
    Path(_import_database_dir.name) / "app-import.db"
)
os.environ["LIVESTOCK_SKIP_LEGACY_IMPORT"] = "1"
from app import (
    create_app,
    create_user,
    get_db,
    provision_bootstrap_admin,
    safe_csv_value,
)
if _configured_database is None:
    os.environ.pop("LIVESTOCK_DATABASE", None)
else:
    os.environ["LIVESTOCK_DATABASE"] = _configured_database
if _configured_legacy_import is None:
    os.environ.pop("LIVESTOCK_SKIP_LEGACY_IMPORT", None)
else:
    os.environ["LIVESTOCK_SKIP_LEGACY_IMPORT"] = _configured_legacy_import
for _name, _value in _bootstrap_environment.items():
    if _value is not None:
        os.environ[_name] = _value


class LivestockAppTestCase(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        database = Path(self.temp_dir.name) / "test.db"
        self.app = create_app({
            "TESTING": True,
            "SECRET_KEY": "test-key",
            "DATABASE": str(database),
        })
        self.client = self.app.test_client()

    def tearDown(self):
        self.temp_dir.cleanup()

    def csrf(self, client=None, path="/index.html"):
        client = client or self.client
        client.get(path)
        with client.session_transaction() as browser_session:
            return browser_session["_csrf_token"]

    def register(self, role="owner", email="owner@example.com", client=None):
        if role == "doctor":
            self.create_admin()
            admin = self.app.test_client()
            self.login(admin, ADMIN_EMAIL, "admin")
            token = self.csrf(admin, "/admin-dashboard")
            response = admin.post("/admin/users/create", data={
                "csrf_token": token,
                "name": "Test User",
                "email": email,
                "phone": "555-0101",
                "password": "SecurePass123",
            })
            if response.status_code == 302:
                doctor = client or self.client
                with doctor.session_transaction() as browser_session:
                    is_logged_in = "user_id" in browser_session
                if is_logged_in:
                    self.logout(doctor)
                return self.login(doctor, email, "doctor")
            return response
        client = client or self.client
        token = self.csrf(client, "/register.html")
        return client.post("/register.html", data={
            "csrf_token": token,
            "name": "Test User",
            "email": email,
            "phone": "555-0101",
            "password": "SecurePass123",
            "confirm_password": "SecurePass123",
            "role": role,
        })

    def logout(self, client=None):
        client = client or self.client
        token = self.csrf(client)
        return client.post("/logout", data={"csrf_token": token})

    def login(self, client, email, role):
        token = self.csrf(client, "/login.html")
        return client.post("/login.html", data={
            "csrf_token": token,
            "email": email,
            "password": "SecurePass123",
            "role": role,
        })

    def create_admin(self):
        with self.app.app_context():
            existing = get_db().execute(
                "SELECT id FROM users WHERE email=?", (ADMIN_EMAIL,)
            ).fetchone()
            if existing:
                return existing["id"]
            user_id = create_user(
                "Test Admin", ADMIN_EMAIL, "555-0100", "SecurePass123", "admin"
            )
            get_db().commit()
            return get_db().execute(
                "SELECT id FROM users WHERE id=?", (user_id,)
            ).fetchone()["id"]

    def database_value(self, query, parameters=()):
        with self.app.app_context():
            return get_db().execute(query, parameters).fetchone()[0]

    def test_registration_hashes_password_and_redirects_as_owner(self):
        response = self.register()
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/owner-dashboard.html")
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            row = connection.execute(
                "SELECT role, password_hash FROM users WHERE email = ?",
                ("owner@example.com",),
            ).fetchone()
            connection.close()
        role, password_hash = row
        self.assertEqual(role, "owner")
        self.assertNotEqual(password_hash, "SecurePass123")
        self.assertTrue(password_hash.startswith("pbkdf2:sha256:600000$"))

    def test_password_confirmation_is_checked_server_side(self):
        token = self.csrf(path="/register.html")
        response = self.client.post("/register.html", data={
            "csrf_token": token,
            "name": "Test User",
            "email": "mismatch@example.com",
            "phone": "555-0101",
            "password": "SecurePass123",
            "confirm_password": "DifferentPass123",
            "role": "owner",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"passwords do not match", response.data.lower())

    def test_protected_pages_require_login_and_role(self):
        self.assertEqual(self.client.get("/owner-dashboard.html").status_code, 302)
        self.assertEqual(self.client.get("/login").status_code, 200)
        self.assertEqual(self.client.get("/register").status_code, 200)
        self.register(role="owner")
        self.assertEqual(self.client.get("/owner-dashboard.html").status_code, 200)
        self.assertEqual(self.client.get("/owner-dashboard").status_code, 200)
        self.assertEqual(self.client.get("/animals").status_code, 200)
        self.assertEqual(self.client.get("/health-records").status_code, 200)
        self.assertEqual(self.client.get("/vaccinations").status_code, 200)
        self.assertEqual(self.client.get("/reports").status_code, 200)
        self.assertEqual(self.client.get("/doctor-dashboard.html").status_code, 403)
        owner_csrf = self.csrf(path="/animals")
        self.assertEqual(self.client.get("/admin-dashboard").status_code, 403)
        self.assertEqual(self.client.post(
            "/admin/users/create", data={"csrf_token": owner_csrf}
        ).status_code, 403)

        doctor = self.app.test_client()
        self.register(role="doctor", email="role-check@example.com", client=doctor)
        self.assertEqual(doctor.get("/admin-dashboard").status_code, 403)
        self.assertEqual(doctor.post(
            "/admin/users/create",
            data={"csrf_token": self.csrf(doctor, "/doctor-dashboard")},
        ).status_code, 403)

    def test_doctor_login_validates_password_and_selected_role(self):
        self.register(role="doctor", email="doctor-login@example.com")
        self.logout()
        token = self.csrf(path="/login.html")
        response = self.client.post("/login.html", data={
            "csrf_token": token,
            "email": "doctor-login@example.com",
            "password": "SecurePass123",
            "role": "doctor",
        })
        self.assertEqual(response.status_code, 302)
        self.assertEqual(response.headers["Location"], "/doctor-dashboard.html")
        self.logout()
        token = self.csrf(path="/login.html")
        response = self.client.post("/login.html", data={
            "csrf_token": token,
            "email": "doctor-login@example.com",
            "password": "WrongPass123",
            "role": "owner",
        })
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"account type is incorrect", response.data.lower())

    def test_owner_can_create_edit_filter_and_delete_animal(self):
        self.register()
        token = self.csrf(path="/animals.html")
        animal_data = {
            "csrf_token": token,
            "animal_id": "COW-001",
            "name": "Daisy",
            "animal_type": "Cow",
            "breed": "Holstein",
            "age": "4",
            "gender": "Female",
            "weight": "510",
            "health_status": "Healthy",
            "details": "Test record",
        }
        response = self.client.post("/animals/create", data=animal_data)
        self.assertEqual(response.status_code, 302)
        listing = self.client.get("/animals.html?q=Daisy")
        self.assertIn(b"COW-001", listing.data)
        filtered = self.client.get("/animals.html?type=Cow&status=Healthy")
        self.assertIn(b"COW-001", filtered.data)
        self.assertNotIn(
            b"COW-001", self.client.get("/animals.html?type=Goat").data
        )
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            animal_pk = connection.execute(
                "SELECT id FROM animals WHERE animal_id='COW-001'"
            ).fetchone()[0]
            connection.close()
        animal_data["name"] = "Daisy Updated"
        response = self.client.post(f"/animals/{animal_pk}/update", data=animal_data)
        self.assertEqual(response.status_code, 302)
        self.assertIn(b"Daisy Updated", self.client.get("/animals.html").data)
        response = self.client.post(
            f"/animals/{animal_pk}/delete",
            data={"csrf_token": self.csrf(path="/animals.html")},
        )
        self.assertEqual(response.status_code, 302)
        self.assertNotIn(b"COW-001", self.client.get("/animals.html").data)

    def test_doctor_can_manage_medical_records_and_export_report(self):
        self.register(role="owner", email="owner@example.com")
        animal_token = self.csrf(path="/animals.html")
        self.client.post("/animals/create", data={
            "csrf_token": animal_token,
            "animal_id": "COW-002",
            "name": "Clover",
            "animal_type": "Cow",
            "breed": "Jersey",
            "age": "3",
            "gender": "Female",
            "weight": "420",
            "health_status": "Healthy",
            "details": "",
        })
        doctor = self.app.test_client()
        self.register(role="doctor", email="doctor@example.com", client=doctor)
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            animal_pk = connection.execute("SELECT id FROM animals WHERE animal_id='COW-002'").fetchone()[0]
            doctor_pk = connection.execute("SELECT id FROM users WHERE email='doctor@example.com'").fetchone()[0]
            connection.close()
        owner_token = self.csrf(self.client, "/animals.html")
        self.client.post(f"/animals/{animal_pk}/assign-doctor", data={
            "csrf_token": owner_token,
            "doctor_id": str(doctor_pk),
        })
        token = self.csrf(doctor, "/health-records.html")
        for changes in (
            {"animal_id": ""},
            {"diagnosis": ""},
            {"record_date": "not-a-date"},
            {"record_date": "2024-W01-1"},
            {"record_date": (date.today() + timedelta(days=1)).isoformat()},
        ):
            response = doctor.post("/health-records/create", data={
                "csrf_token": token,
                "animal_id": str(animal_pk),
                "record_date": date.today().isoformat(),
                "symptoms": "Low appetite",
                "diagnosis": "Digestive concern",
                "treatment": "Monitor and hydrate",
                **changes,
            })
            self.assertEqual(response.status_code, 302)
            self.assertEqual(self.database_value(
                "SELECT COUNT(*) FROM health_records"
            ), 0)
        response = doctor.post("/health-records/create", data={
            "csrf_token": token,
            "animal_id": str(animal_pk),
            "record_date": date.today().isoformat(),
            "symptoms": "Low appetite",
            "diagnosis": "Digestive concern",
            "treatment": "Monitor and hydrate",
            "medicines": "Electrolytes",
            "notes": "Review in three days",
        })
        self.assertEqual(response.status_code, 302)
        self.assertIn(b"Digestive concern", doctor.get("/health-records.html").data)
        self.assertIsNotNone(self.database_value(
            "SELECT created_at FROM health_records"
        ))
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            record_pk = connection.execute(
                "SELECT id FROM health_records"
            ).fetchone()[0]
            connection.close()
        edit_token = self.csrf(doctor, "/health-records.html")
        response = doctor.post(f"/health-records/{record_pk}/update", data={
            "csrf_token": edit_token,
            "animal_id": str(animal_pk),
            "record_date": date.today().isoformat(),
            "symptoms": "Low appetite",
            "diagnosis": "Digestive concern improved",
            "treatment": "Continue monitoring",
            "medicines": "Electrolytes",
            "notes": "Follow-up complete",
        })
        self.assertEqual(response.status_code, 302)
        self.assertIn(b"Digestive concern improved", doctor.get("/health-records.html").data)
        status_token = self.csrf(doctor)
        doctor.post(f"/animals/{animal_pk}/status", data={
            "csrf_token": status_token,
            "health_status": "Sick",
        })
        self.assertIn(b"Sick", doctor.get("/animals.html").data)
        vaccination_token = self.csrf(doctor, "/vaccinations.html")
        for changes in (
            {"vaccine_name": ""},
            {"vaccination_date": "not-a-date"},
            {"vaccination_date": "2024-W01-1"},
            {"next_date": (date.today() - timedelta(days=1)).isoformat()},
        ):
            response = doctor.post("/vaccinations/create", data={
                "csrf_token": vaccination_token,
                "animal_id": str(animal_pk),
                "vaccine_name": "Clostridial",
                "vaccination_date": date.today().isoformat(),
                "next_date": (date.today() + timedelta(days=15)).isoformat(),
                "status": "Upcoming",
                "remarks": "Annual booster",
                **changes,
            })
            self.assertEqual(response.status_code, 302)
            self.assertEqual(self.database_value(
                "SELECT COUNT(*) FROM vaccinations"
            ), 0)
        vaccination_data = {
            "csrf_token": vaccination_token,
            "animal_id": str(animal_pk),
            "vaccine_name": "Clostridial",
            "vaccination_date": date.today().isoformat(),
            "next_date": (date.today() + timedelta(days=15)).isoformat(),
            "status": "Upcoming",
            "remarks": "Annual booster",
        }
        self.assertEqual(
            doctor.post("/vaccinations/create", data=vaccination_data).status_code,
            302,
        )
        self.assertEqual(
            doctor.post("/vaccinations/create", data=vaccination_data).status_code,
            302,
        )
        self.assertEqual(self.database_value(
            "SELECT COUNT(*) FROM vaccinations"
        ), 2)
        self.assertIn(b"Clostridial", doctor.get("/vaccinations.html").data)
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            vaccination_pk = connection.execute(
                "SELECT id FROM vaccinations"
            ).fetchone()[0]
            connection.close()
        update_token = self.csrf(doctor, "/vaccinations.html")
        doctor.post(f"/vaccinations/{vaccination_pk}/update", data={
            "csrf_token": update_token,
            "animal_id": str(animal_pk),
            "vaccine_name": "Clostridial booster",
            "vaccination_date": (date.today() - timedelta(days=30)).isoformat(),
            "next_date": date.today().isoformat(),
            "status": "Upcoming",
            "remarks": "Follow-up due",
        })
        vaccination_page = doctor.get("/vaccinations.html")
        self.assertIn(b"Clostridial booster", vaccination_page.data)
        self.assertIn(b'<span class="badge badge-danger">Due</span>', vaccination_page.data)
        self.assertIn(b"Clostridial", doctor.get("/reports.csv").data)
        self.assertEqual(doctor.get("/reports.csv").mimetype, "text/csv")
        delete_token = self.csrf(doctor)
        self.assertEqual(doctor.post(
            f"/vaccinations/{vaccination_pk}/delete",
            data={"csrf_token": delete_token},
        ).status_code, 302)
        delete_token = self.csrf(doctor)
        self.assertEqual(doctor.post(
            f"/health-records/{record_pk}/delete",
            data={"csrf_token": delete_token},
        ).status_code, 302)

    def test_owner_data_is_scoped_and_posts_require_csrf(self):
        self.register(email="first-owner@example.com")
        token = self.csrf(path="/animals.html")
        self.client.post("/animals/create", data={
            "csrf_token": token,
            "animal_id": "PRIVATE-1",
            "name": "Private animal",
            "animal_type": "Goat",
            "breed": "",
            "age": "",
            "gender": "",
            "weight": "",
            "health_status": "Healthy",
            "details": "",
        })
        second_owner = self.app.test_client()
        self.register(email="second-owner@example.com", client=second_owner)
        self.assertNotIn(b"PRIVATE-1", second_owner.get("/animals.html").data)
        self.assertNotIn(
            b"PRIVATE-1",
            second_owner.get("/animals.html?q=%27%20OR%201%3D1%20--").data,
        )
        self.assertEqual(second_owner.post("/logout").status_code, 400)

    def test_upcoming_and_overdue_vaccination_reminders_are_role_scoped(self):
        with self.app.app_context():
            owner_id = create_user(
                "First Owner", "reminder-owner@example.com", "555-0101",
                "SecurePass123", "owner",
            )
            other_owner_id = create_user(
                "Other Owner", "other-reminder-owner@example.com", "555-0102",
                "SecurePass123", "owner",
            )
            doctor_id = create_user(
                "Assigned Doctor", "reminder-doctor@example.com", "555-0103",
                "SecurePass123", "doctor",
            )
            other_doctor_id = create_user(
                "Other Doctor", "other-reminder-doctor@example.com", "555-0104",
                "SecurePass123", "doctor",
            )
            db = get_db()
            db.execute(
                """INSERT INTO animals
                   (animal_id, name, animal_type, owner_id, assigned_doctor_id)
                   VALUES ('REMINDER-1', 'First Animal', 'Cow', ?, ?)""",
                (owner_id, doctor_id),
            )
            db.execute(
                """INSERT INTO animals
                   (animal_id, name, animal_type, owner_id, assigned_doctor_id)
                   VALUES ('REMINDER-2', 'Other Animal', 'Goat', ?, ?)""",
                (other_owner_id, other_doctor_id),
            )
            first_animal_id = db.execute(
                "SELECT id FROM animals WHERE animal_id='REMINDER-1'"
            ).fetchone()["id"]
            other_animal_id = db.execute(
                "SELECT id FROM animals WHERE animal_id='REMINDER-2'"
            ).fetchone()["id"]
            today = date.today()
            for animal_id, doctor_pk, vaccine, next_date in (
                (first_animal_id, doctor_id, "Due First Vaccine", today - timedelta(days=2)),
                (first_animal_id, doctor_id, "Soon First Vaccine", today + timedelta(days=10)),
                (other_animal_id, other_doctor_id, "Private Vaccine", today + timedelta(days=5)),
            ):
                db.execute(
                    """INSERT INTO vaccinations
                       (animal_id, doctor_id, vaccine_name, vaccination_date, next_date)
                       VALUES (?, ?, ?, ?, ?)""",
                    (
                        animal_id, doctor_pk, vaccine,
                        (today - timedelta(days=365)).isoformat(), next_date.isoformat(),
                    ),
                )
            db.commit()

        owner = self.app.test_client()
        self.assertEqual(self.login(owner, "reminder-owner@example.com", "owner").status_code, 302)
        owner_dashboard = owner.get("/owner-dashboard.html")
        self.assertIn(b"Due First Vaccine", owner_dashboard.data)
        self.assertIn(b"Soon First Vaccine", owner_dashboard.data)
        self.assertNotIn(b"Private Vaccine", owner_dashboard.data)
        self.assertIn(b"Overdue vaccinations", owner_dashboard.data)
        owner_report = owner.get("/reports.html")
        self.assertIn(b"Due First Vaccine", owner_report.data)
        self.assertIn(b"Soon First Vaccine", owner_report.data)
        self.assertNotIn(b"Private Vaccine", owner_report.data)

        self.logout(owner)
        doctor = self.app.test_client()
        self.assertEqual(self.login(doctor, "reminder-doctor@example.com", "doctor").status_code, 302)
        doctor_dashboard = doctor.get("/doctor-dashboard.html")
        self.assertIn(b"Due First Vaccine", doctor_dashboard.data)
        self.assertIn(b"Soon First Vaccine", doctor_dashboard.data)
        self.assertNotIn(b"Private Vaccine", doctor_dashboard.data)
        self.assertEqual(
            self.login(owner, "other-reminder-owner@example.com", "owner").status_code, 302
        )
        self.assertNotIn(b"Due First Vaccine", owner.get("/vaccinations.html").data)

    def test_admin_owner_and_doctor_access_isolation_assignment_and_activation(self):
        admin_id = self.create_admin()
        admin = self.app.test_client()
        self.assertEqual(self.login(admin, ADMIN_EMAIL, "admin").status_code, 302)
        admin_token = self.csrf(admin, "/admin-dashboard.html")
        for name, email in (
            ("Assigned Doctor", "assigned-doctor@example.com"),
            ("Other Doctor", "other-doctor@example.com"),
        ):
            response = admin.post("/admin/users/create", data={
                "csrf_token": admin_token,
                "name": name,
                "email": email,
                "phone": "555-0101",
                "password": "SecurePass123",
                "role": "admin" if email == "other-doctor@example.com" else "doctor",
            })
            self.assertEqual(response.status_code, 302)

        with self.app.app_context():
            doctor_id = get_db().execute(
                "SELECT id FROM users WHERE email='assigned-doctor@example.com'"
            ).fetchone()["id"]
            other_doctor_id = get_db().execute(
                "SELECT id FROM users WHERE email='other-doctor@example.com'"
            ).fetchone()["id"]
            self.assertEqual(get_db().execute(
                "SELECT role FROM users WHERE id=?", (other_doctor_id,)
            ).fetchone()["role"], "doctor")

        owner = self.app.test_client()
        self.register(email="multi-owner-one@example.com", client=owner)
        animal_token = self.csrf(owner, "/animals.html")
        self.assertEqual(owner.post("/animals/create", data={
            "csrf_token": animal_token,
            "animal_id": "OWNER-ONE-ANIMAL",
            "name": "Owner One Animal",
            "animal_type": "Cow",
            "breed": "Holstein",
            "age": "3",
            "gender": "Female",
            "weight": "400",
            "health_status": "Healthy",
            "details": "",
        }).status_code, 302)
        with self.app.app_context():
            animal_id = get_db().execute(
                "SELECT id FROM animals WHERE animal_id='OWNER-ONE-ANIMAL'"
            ).fetchone()["id"]

        request_token = self.csrf(owner, "/animals.html")
        response = owner.post(
            f"/animals/{animal_id}/request-doctor",
            data={"csrf_token": request_token, "doctor_id": str(doctor_id)},
        )
        self.assertEqual(response.status_code, 302)

        doctor = self.app.test_client()
        self.assertEqual(self.login(doctor, "assigned-doctor@example.com", "doctor").status_code, 302)
        self.assertNotIn(b"OWNER-ONE-ANIMAL", doctor.get("/animals.html").data)
        record_token = self.csrf(doctor, "/health-records.html")
        doctor.post("/health-records/create", data={
            "csrf_token": record_token,
            "animal_id": str(animal_id),
            "record_date": date.today().isoformat(),
            "symptoms": "Cough",
            "diagnosis": "Respiratory issue",
            "treatment": "Rest",
            "medicines": "",
            "notes": "",
        })
        with self.app.app_context():
            self.assertEqual(get_db().execute("SELECT COUNT(*) FROM health_records").fetchone()[0], 0)

        dashboard_token = self.csrf(doctor, "/doctor-dashboard.html")
        pending = self.database_value(
            "SELECT id FROM doctor_requests WHERE animal_id=? AND doctor_id=?",
            (animal_id, doctor_id),
        )
        response = doctor.post(
            f"/doctor/requests/{pending}/accept",
            data={"csrf_token": dashboard_token},
        )
        self.assertEqual(response.status_code, 302)
        self.assertIn(b"OWNER-ONE-ANIMAL", doctor.get("/animals.html").data)
        self.assertEqual(doctor.post(
            "/health-records/create",
            data={
                "csrf_token": self.csrf(doctor, "/health-records.html"),
                "animal_id": str(animal_id),
                "record_date": date.today().isoformat(),
                "symptoms": "Cough",
                "diagnosis": "Respiratory issue",
                "treatment": "Rest",
                "medicines": "Electrolytes",
                "notes": "",
            },
        ).status_code, 302)
        self.assertIn(b"Respiratory issue", owner.get("/health-records.html").data)

        other_doctor = self.app.test_client()
        self.assertEqual(self.login(other_doctor, "other-doctor@example.com", "doctor").status_code, 302)
        self.assertNotIn(b"OWNER-ONE-ANIMAL", other_doctor.get("/animals.html").data)
        self.assertEqual(other_doctor.post(
            f"/animals/{animal_id}/status",
            data={"csrf_token": self.csrf(other_doctor), "health_status": "Sick"},
        ).status_code, 404)

        second_owner = self.app.test_client()
        self.register(email="multi-owner-two@example.com", client=second_owner)
        self.assertNotIn(b"OWNER-ONE-ANIMAL", second_owner.get("/animals.html").data)
        self.assertEqual(second_owner.post(
            f"/animals/{animal_id}/delete",
            data={"csrf_token": self.csrf(second_owner, "/animals.html")},
        ).status_code, 404)
        create_token = self.csrf(second_owner, "/animals.html")
        self.assertEqual(second_owner.post("/animals/create", data={
            "csrf_token": create_token,
            "animal_id": "OWNER-TWO-ANIMAL",
            "name": "Owner Two Animal",
            "animal_type": "Goat",
            "breed": "",
            "age": "",
            "gender": "",
            "weight": "",
            "health_status": "Healthy",
            "details": "",
        }).status_code, 302)
        with self.app.app_context():
            second_animal_id = get_db().execute(
                "SELECT id FROM animals WHERE animal_id='OWNER-TWO-ANIMAL'"
            ).fetchone()["id"]
        second_owner_token = self.csrf(second_owner, "/animals.html")
        self.assertEqual(second_owner.post(
            f"/animals/{second_animal_id}/assign-doctor",
            data={"csrf_token": second_owner_token, "doctor_id": str(other_doctor_id)},
        ).status_code, 302)
        self.assertIn(b"OWNER-TWO-ANIMAL", other_doctor.get("/animals.html").data)
        self.assertNotIn(b"OWNER-ONE-ANIMAL", other_doctor.get("/animals.html").data)

        admin_token = self.csrf(admin, "/admin-dashboard.html")
        self.assertEqual(admin.post(
            f"/admin/animals/{second_animal_id}/assign-doctor",
            data={"csrf_token": admin_token, "doctor_id": str(doctor_id)},
        ).status_code, 302)
        with self.app.app_context():
            self.assertEqual(get_db().execute(
                "SELECT assigned_doctor_id FROM animals WHERE id=?",
                (second_animal_id,),
            ).fetchone()["assigned_doctor_id"], doctor_id)
        self.assertEqual(admin.post(
            f"/admin/animals/{second_animal_id}/assign-doctor",
            data={"csrf_token": admin_token, "doctor_id": ""},
        ).status_code, 302)
        with self.app.app_context():
            self.assertIsNone(get_db().execute(
                "SELECT assigned_doctor_id FROM animals WHERE id=?",
                (second_animal_id,),
            ).fetchone()["assigned_doctor_id"])

        admin_token = self.csrf(admin, "/admin-dashboard.html")
        update_data = {
            "csrf_token": admin_token,
            "name": "Assigned Doctor",
            "email": "assigned-doctor@example.com",
            "phone": "555-0101",
            "role": "doctor",
            "active": "",
            "password": "",
        }
        response = admin.post(f"/admin/users/{doctor_id}/update", data=update_data)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(doctor.get("/doctor-dashboard.html").status_code, 302)
        with self.app.app_context():
            self.assertIsNone(get_db().execute(
                "SELECT assigned_doctor_id FROM animals WHERE id=?", (animal_id,)
            ).fetchone()["assigned_doctor_id"])
            ended_assignment = get_db().execute(
                """SELECT ended_at FROM doctor_assignments
                   WHERE animal_id=? AND doctor_id=? ORDER BY id DESC LIMIT 1""",
                (animal_id, doctor_id),
            ).fetchone()
            self.assertIsNotNone(ended_assignment["ended_at"])
        update_data["active"] = "1"
        self.assertEqual(admin.post(
            f"/admin/users/{doctor_id}/update", data=update_data
        ).status_code, 302)

        self.assertEqual(admin.get("/admin-dashboard.html").status_code, 200)
        self.assertEqual(admin_id, self.database_value(
            "SELECT id FROM users WHERE email=?", (ADMIN_EMAIL,)
        ))

    def test_legacy_database_migration_adds_admin_and_assignment_relationships(self):
        legacy_path = Path(self.temp_dir.name) / "legacy.db"
        connection = sqlite3.connect(legacy_path)
        connection.executescript("""
            PRAGMA foreign_keys=ON;
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                phone TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role IN ('owner', 'doctor')),
                created_at TEXT NOT NULL DEFAULT (datetime('now'))
            );
            CREATE TABLE animals (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                animal_id TEXT NOT NULL UNIQUE COLLATE NOCASE,
                name TEXT NOT NULL,
                animal_type TEXT NOT NULL,
                breed TEXT NOT NULL DEFAULT '',
                age REAL,
                gender TEXT NOT NULL DEFAULT '',
                weight REAL,
                health_status TEXT NOT NULL DEFAULT 'Healthy',
                details TEXT NOT NULL DEFAULT '',
                owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                registration_date TEXT NOT NULL DEFAULT (date('now'))
            );
            INSERT INTO users (id,name,email,phone,password_hash,role)
                VALUES (1,'Legacy owner','legacy-owner@example.com','555-0100','hash','owner');
            INSERT INTO animals (id,animal_id,name,animal_type,owner_id)
                VALUES (1,'LEGACY-1','Legacy animal','Cow',1);
        """)
        connection.close()
        migrated_app = create_app({
            "TESTING": True,
            "SECRET_KEY": "migration-test",
            "DATABASE": str(legacy_path),
        })
        with migrated_app.app_context():
            db = sqlite3.connect(legacy_path)
            db.row_factory = sqlite3.Row
            user = db.execute("SELECT id, role, active FROM users WHERE id=1").fetchone()
            animal = db.execute(
                "SELECT owner_id, assigned_doctor_id FROM animals WHERE id=1"
            ).fetchone()
            foreign_key_errors = db.execute("PRAGMA foreign_key_check").fetchall()
            assignment_table = db.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name='doctor_assignments'"
            ).fetchone()
            assignment_foreign_keys = db.execute(
                "PRAGMA foreign_key_list(doctor_assignments)"
            ).fetchall()
            db.close()
        self.assertEqual((user["role"], user["active"]), ("owner", 1))
        self.assertEqual((animal["owner_id"], animal["assigned_doctor_id"]), (1, None))
        self.assertIsNotNone(assignment_table)
        self.assertEqual(len(assignment_foreign_keys), 3)
        self.assertEqual(foreign_key_errors, [])

    def test_legacy_bcrypt_hash_is_upgraded_after_successful_login(self):
        self.register()
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            legacy_hash = bcrypt.hashpw(
                b"SecurePass123", bcrypt.gensalt()
            ).decode("ascii").replace("$2b$", "$2y$")
            connection.execute(
                "UPDATE users SET password_hash=? WHERE email=?",
                (legacy_hash, "owner@example.com"),
            )
            connection.commit()
            connection.close()
        self.logout()
        token = self.csrf(path="/login.html")
        response = self.client.post("/login.html", data={
            "csrf_token": token,
            "email": "owner@example.com",
            "password": "SecurePass123",
            "role": "owner",
        })
        self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            upgraded_hash = connection.execute(
                "SELECT password_hash FROM users WHERE email=?",
                ("owner@example.com",),
            ).fetchone()[0]
            connection.close()
        self.assertTrue(upgraded_hash.startswith("pbkdf2:sha256:600000$"))

    def test_existing_scrypt_hashes_remain_valid_during_password_upgrade(self):
        self.register()
        with self.app.app_context():
            connection = sqlite3.connect(self.app.config["DATABASE"])
            connection.execute(
                "UPDATE users SET password_hash=? WHERE email=?",
                (generate_password_hash("SecurePass123"), "owner@example.com"),
            )
            connection.commit()
            connection.close()
        self.logout()
        token = self.csrf(path="/login.html")
        response = self.client.post("/login.html", data={
            "csrf_token": token,
            "email": "owner@example.com",
            "password": "SecurePass123",
            "role": "owner",
        })
        self.assertEqual(response.status_code, 302)
        password_hash = self.database_value(
            "SELECT password_hash FROM users WHERE email='owner@example.com'"
        )
        self.assertTrue(password_hash.startswith("scrypt:"))

    def test_default_secret_key_is_not_the_public_development_key(self):
        app = create_app({
            "TESTING": True,
            "DATABASE": str(Path(self.temp_dir.name) / "default-secret.db"),
        })
        self.assertNotEqual(app.config["SECRET_KEY"], "local-development-key-change-me")
        self.assertGreaterEqual(len(app.config["SECRET_KEY"]), 64)

    def test_test_database_does_not_import_legacy_user_data(self):
        self.assertEqual(self.database_value("SELECT COUNT(*) FROM users"), 0)

    def test_owner_registration_assigns_owner_when_role_is_omitted(self):
        data = {
            "name": "Test Owner",
            "email": "implicit-owner@example.com",
            "phone": "555-0101",
            "password": "SecurePass123",
            "confirm_password": "SecurePass123",
            "csrf_token": self.csrf(path="/register"),
        }
        response = self.client.post("/register", data=data)
        self.assertEqual(response.status_code, 302)
        self.assertEqual(
            self.database_value(
                "SELECT role FROM users WHERE email='implicit-owner@example.com'"
            ),
            "owner",
        )

    def test_bootstrap_provisions_only_authorized_admin_and_preserves_old_accounts(self):
        with self.app.app_context():
            create_user(
                "Legacy Admin", "legacy-admin@example.com", "555-0102",
                "OldPassword123", "admin",
            )
            legacy_hash = get_db().execute(
                "SELECT password_hash FROM users WHERE email='legacy-admin@example.com'"
            ).fetchone()["password_hash"]
            with patch.dict(os.environ, {
                "LIVESTOCK_ADMIN_EMAIL": ADMIN_EMAIL,
                "LIVESTOCK_ADMIN_PASSWORD": "BootstrapPass123",
            }):
                provision_bootstrap_admin()
            admin = get_db().execute(
                "SELECT role, active, password_hash FROM users WHERE email=?",
                (ADMIN_EMAIL,),
            ).fetchone()
            other = get_db().execute(
                "SELECT active, password_hash FROM users WHERE email='legacy-admin@example.com'"
            ).fetchone()
            self.assertEqual((admin["role"], admin["active"]), ("admin", 1))
            self.assertTrue(check_password_hash(admin["password_hash"], "BootstrapPass123"))
            self.assertEqual(other["active"], 0)
            self.assertEqual(other["password_hash"], legacy_hash)

    def test_non_authorized_admin_cannot_login_or_access_admin_routes(self):
        with self.app.app_context():
            create_user(
                "Other Admin", "other-admin@example.com", "555-0103",
                "SecurePass123", "admin",
            )
        response = self.login(self.client, "other-admin@example.com", "admin")
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"incorrect", response.data.lower())
        self.assertEqual(self.client.get("/admin-dashboard").status_code, 302)

    def test_testing_app_does_not_provision_bootstrap_accounts(self):
        database = str(Path(self.temp_dir.name) / "bootstrap-test.db")
        with patch.dict(os.environ, {
            "LIVESTOCK_ADMIN_EMAIL": "bootstrap@example.test",
            "LIVESTOCK_ADMIN_PASSWORD": "BootstrapPass123",
        }):
            app = create_app({
                "TESTING": True,
                "SECRET_KEY": "bootstrap-test",
                "DATABASE": database,
            })
        with app.app_context():
            self.assertEqual(get_db().execute(
                "SELECT COUNT(*) FROM users"
            ).fetchone()[0], 0)

    def test_csv_export_neutralizes_formula_values_after_whitespace(self):
        for value in ("=1+1", " =1+1", "\t=1+1", "\r=1+1", "\n=1+1",
                      "+SUM(1,1)", "-1+1", "@SUM(1,1)"):
            with self.subTest(value=value):
                self.assertEqual(safe_csv_value(value), "'" + value)
        self.assertEqual(safe_csv_value("ordinary text"), "ordinary text")

    def test_registration_rejects_invalid_input_admin_role_and_duplicate_email(self):
        existing_users = self.database_value("SELECT COUNT(*) FROM users")
        valid = {
            "name": "Test User",
            "email": "validation@example.com",
            "phone": "555-0101",
            "password": "SecurePass123",
            "confirm_password": "SecurePass123",
            "role": "owner",
        }
        invalid_cases = (
            {"name": ""},
            {"email": "not-an-email"},
            {"password": "", "confirm_password": ""},
            {"password": "weak", "confirm_password": "weak"},
            {"confirm_password": "DifferentPass123"},
            {"role": "admin"},
            {"role": "doctor"},
        )
        for changes in invalid_cases:
            with self.subTest(changes=changes):
                data = {**valid, **changes, "csrf_token": self.csrf(path="/register")}
                response = self.client.post("/register", data=data)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(
                    self.database_value("SELECT COUNT(*) FROM users"), existing_users
                )

        self.assertEqual(self.register(email="validation@example.com").status_code, 302)
        self.logout()
        duplicate = {
            **valid,
            "csrf_token": self.csrf(path="/register"),
        }
        response = self.client.post("/register", data=duplicate)
        self.assertEqual(response.status_code, 200)
        self.assertIn(b"already exists", response.data.lower())
        self.assertEqual(
            self.database_value("SELECT COUNT(*) FROM users"), existing_users + 1
        )

    def test_login_failures_logout_and_missing_csrf(self):
        self.register(email="login-check@example.com")
        self.logout()
        token = self.csrf(path="/login")
        for email, password in (
            ("login-check@example.com", "WrongPass123"),
            ("unregistered@example.com", "SecurePass123"),
            ("' OR 1=1 --", "SecurePass123"),
            ("", ""),
        ):
            with self.subTest(email=email, password=password):
                response = self.client.post("/login", data={
                    "csrf_token": token,
                    "email": email,
                    "password": password,
                    "role": "owner",
                })
                self.assertEqual(response.status_code, 200)
                self.assertIn(b"incorrect", response.data.lower())

        self.assertEqual(self.client.post("/logout").status_code, 400)
        self.assertEqual(self.login(
            self.client, "login-check@example.com", "owner"
        ).status_code, 302)
        self.assertEqual(self.client.get("/owner-dashboard").status_code, 200)
        self.logout()
        self.assertEqual(self.client.get("/owner-dashboard").status_code, 302)

    def test_animal_validation_duplicate_ids_xss_and_database_persistence(self):
        self.register()
        base = {
            "animal_id": "VALIDATION-1",
            "name": "Daisy",
            "animal_type": "Cow",
            "breed": "Holstein",
            "age": "0",
            "gender": "Female",
            "weight": "0.1",
            "health_status": "Healthy",
            "details": "",
        }
        invalid_cases = (
            {"name": ""},
            {"animal_type": ""},
            {"age": "-1"},
            {"age": "NaN"},
            {"weight": "-1"},
            {"weight": "0"},
            {"gender": "unknown"},
            {"details": "x" * 4001},
        )
        for changes in invalid_cases:
            with self.subTest(changes=changes):
                response = self.client.post("/animals/create", data={
                    **base, **changes, "csrf_token": self.csrf(path="/animals"),
                })
                self.assertEqual(response.status_code, 302)
                self.assertEqual(self.database_value("SELECT COUNT(*) FROM animals"), 0)

        xss_name = "<script>alert(1)</script>"
        response = self.client.post("/animals/create", data={
            **base, "name": xss_name, "animal_id": "SAFE-HTML",
            "csrf_token": self.csrf(path="/animals"),
        })
        self.assertEqual(response.status_code, 302)
        listing = self.client.get("/animals?q=SAFE-HTML")
        self.assertIn(b"&lt;script&gt;", listing.data)
        self.assertNotIn(xss_name.encode(), listing.data)

        duplicate = self.client.post("/animals/create", data={
            **base, "animal_id": "SAFE-HTML",
            "csrf_token": self.csrf(path="/animals"),
        })
        self.assertEqual(duplicate.status_code, 302)
        self.assertEqual(self.database_value("SELECT COUNT(*) FROM animals"), 1)

        restarted_app = create_app({
            "TESTING": True,
            "SECRET_KEY": "restart-test",
            "DATABASE": self.app.config["DATABASE"],
        })
        with restarted_app.app_context():
            saved = get_db().execute(
                "SELECT name, age, weight FROM animals WHERE animal_id='SAFE-HTML'"
            ).fetchone()
        self.assertEqual(saved["name"], xss_name)
        self.assertEqual(saved["age"], 0)
        self.assertAlmostEqual(saved["weight"], 0.1)

    def test_admin_search_navigation_and_read_only_record_access(self):
        self.create_admin()
        with self.app.app_context():
            create_user("Filtered Owner", "filtered@example.com", "555-0101",
                        "SecurePass123", "owner")
            create_user("Filtered Doctor", "doctor-filter@example.com", "555-0102",
                        "SecurePass123", "doctor")
            get_db().commit()
        admin = self.app.test_client()
        self.assertEqual(self.login(admin, ADMIN_EMAIL, "admin").status_code, 302)
        response = admin.get("/admin-dashboard?q=Filtered&status=active")
        self.assertNotIn(b"Filtered Owner", response.data)
        self.assertIn(b"Filtered Doctor", response.data)
        for path in ("/animals", "/health-records", "/vaccinations", "/reports"):
            with self.subTest(path=path):
                page = admin.get(path)
                self.assertEqual(page.status_code, 200)
        self.assertIn(b'href="/health-records.html"', response.data)
        self.assertIn(b'href="/reports.html"', response.data)

    def test_role_dashboards_and_profile_page_render(self):
        self.create_admin()
        admin = self.app.test_client()
        owner = self.app.test_client()
        doctor = self.app.test_client()
        self.assertEqual(self.login(admin, ADMIN_EMAIL, "admin").status_code, 302)
        self.assertEqual(self.register(email="dashboard-owner@example.com", client=owner).status_code, 302)
        self.assertEqual(self.register(
            role="doctor", email="dashboard-doctor@example.com", client=doctor
        ).status_code, 302)

        for client, dashboard_path, dashboard_copy in (
            (admin, "/admin-dashboard", b"Total registered animals"),
            (owner, "/owner-dashboard", b"Recent animal registrations"),
            (doctor, "/doctor-dashboard", b"Assigned animals"),
        ):
            with self.subTest(dashboard=dashboard_path):
                response = client.get(dashboard_path)
                self.assertEqual(response.status_code, 200)
                self.assertIn(dashboard_copy, response.data)
                self.assertIn(b"Vaccinations", response.data)
                self.assertIn(b'href="/profile.html"', response.data)
                profile = client.get("/profile")
                self.assertEqual(profile.status_code, 200)
                self.assertIn(b"Your profile", profile.data)

    def test_contact_administrator_persists_messages_and_admin_can_manage_status(self):
        self.create_admin()
        owner = self.app.test_client()
        admin = self.app.test_client()
        self.register(email="contact-owner@example.com", client=owner)
        csrf = self.csrf(owner, "/profile")

        empty = owner.post("/contact-administrator", data={
            "csrf_token": csrf, "subject": "  ", "message": "  ",
        }, follow_redirects=True)
        self.assertIn(b"Enter both a subject and message.", empty.data)
        self.assertEqual(
            self.database_value("SELECT COUNT(*) FROM administrator_messages"), 0
        )

        submitted = owner.post("/contact-administrator", data={
            "csrf_token": csrf,
            "subject": "Account access",
            "message": "Please help me update my account.",
        }, follow_redirects=True)
        self.assertIn(b"Your message has been sent to the administrator.", submitted.data)
        with self.app.app_context():
            saved = get_db().execute(
                "SELECT * FROM administrator_messages"
            ).fetchone()
            message_id = saved["id"]
            self.assertEqual(saved["name"], "Test User")
            self.assertEqual(saved["email"], "contact-owner@example.com")
            self.assertEqual(saved["account_type"], "owner")
            self.assertEqual(saved["status"], "unread")
            self.assertTrue(saved["created_at"])

        self.assertEqual(owner.get("/admin-dashboard").status_code, 403)
        self.assertEqual(
            owner.post(
                f"/admin/messages/{message_id}/status",
                data={"csrf_token": csrf, "status": "read"},
            ).status_code,
            403,
        )
        self.assertEqual(self.login(admin, ADMIN_EMAIL, "admin").status_code, 302)
        inbox = admin.get("/admin-dashboard")
        self.assertIn(b"Please help me update my account.", inbox.data)
        self.assertIn(b"contact-owner@example.com", inbox.data)
        self.assertIn(b"Unread", inbox.data)
        status_csrf = self.csrf(admin, "/admin-dashboard")
        changed = admin.post(
            f"/admin/messages/{message_id}/status",
            data={"csrf_token": status_csrf, "status": "read"},
        )
        self.assertEqual(changed.status_code, 302)
        self.assertEqual(
            self.database_value(
                "SELECT status FROM administrator_messages WHERE id=?",
                (message_id,),
            ),
            "read",
        )

    def test_contact_administrator_requires_authentication_and_handles_storage_errors(self):
        anonymous = self.client.post("/contact-administrator", data={
            "csrf_token": self.csrf(path="/login"), "subject": "Help", "message": "Need help",
        })
        self.assertEqual(anonymous.status_code, 302)

        self.register()
        token = self.csrf(self.client, "/profile")
        with patch("app.get_db") as get_database:
            get_database.return_value.execute.side_effect = sqlite3.OperationalError(
                "database unavailable"
            )
            response = self.client.post(
                "/contact-administrator",
                data={"csrf_token": token, "subject": "Help", "message": "Need help"},
                follow_redirects=True,
            )
        self.assertIn(b"Your message could not be saved.", response.data)

    def test_doctors_cannot_view_or_modify_other_doctors_records(self):
        with self.app.app_context():
            owner_id = create_user("Owner", "scope-owner@example.com", "555-0101",
                                   "SecurePass123", "owner")
            create_user("Doctor A", "scope-a@example.com", "555-0102",
                        "SecurePass123", "doctor")
            doctor_b = create_user("Doctor B", "scope-b@example.com", "555-0103",
                                   "SecurePass123", "doctor")
            db = get_db()
            db.execute(
                """INSERT INTO animals
                   (animal_id, name, animal_type, owner_id, assigned_doctor_id)
                   VALUES ('DOCTOR-B-ONLY', 'Private animal', 'Goat', ?, ?)""",
                (owner_id, doctor_b),
            )
            animal_id = db.execute(
                "SELECT id FROM animals WHERE animal_id='DOCTOR-B-ONLY'"
            ).fetchone()["id"]
            db.execute(
                """INSERT INTO health_records
                   (animal_id, doctor_id, record_date, symptoms, diagnosis, treatment)
                   VALUES (?, ?, ?, 'Cough', 'Private diagnosis', 'Rest')""",
                (animal_id, doctor_b, date.today().isoformat()),
            )
            record_id = db.execute(
                "SELECT id FROM health_records WHERE animal_id=?", (animal_id,)
            ).fetchone()["id"]
            db.execute(
                """INSERT INTO vaccinations
                   (animal_id, doctor_id, vaccine_name, vaccination_date)
                   VALUES (?, ?, 'Private vaccine', ?)""",
                (animal_id, doctor_b, date.today().isoformat()),
            )
            vaccination_id = db.execute(
                "SELECT id FROM vaccinations WHERE animal_id=?", (animal_id,)
            ).fetchone()["id"]
            db.commit()

        doctor = self.app.test_client()
        self.assertEqual(self.login(doctor, "scope-a@example.com", "doctor").status_code, 302)
        for path in ("/animals", "/health-records", "/vaccinations", "/reports",
                     "/reports.csv"):
            page = doctor.get(path)
            self.assertNotIn(b"DOCTOR-B-ONLY", page.data)
            self.assertNotIn(b"Private diagnosis", page.data)
            self.assertNotIn(b"Private vaccine", page.data)
        csrf = self.csrf(doctor, "/health-records")
        changed_record = doctor.post(
            f"/health-records/{record_id}/update",
            data={
                "csrf_token": csrf, "animal_id": str(animal_id),
                "record_date": date.today().isoformat(), "symptoms": "Changed",
                "diagnosis": "Changed", "treatment": "Changed",
            },
        )
        self.assertEqual(changed_record.status_code, 404)
        self.assertEqual(doctor.post(
            f"/health-records/{record_id}/delete", data={"csrf_token": csrf}
        ).status_code, 404)
        self.assertEqual(doctor.post(
            f"/vaccinations/{vaccination_id}/delete", data={"csrf_token": csrf}
        ).status_code, 404)
        self.assertEqual(doctor.post(
            "/health-records/create",
            data={
                "csrf_token": csrf, "animal_id": str(animal_id),
                "record_date": date.today().isoformat(), "symptoms": "Cough",
                "diagnosis": "Trying to write", "treatment": "None",
            },
        ).status_code, 302)
        with self.app.app_context():
            self.assertEqual(get_db().execute(
                "SELECT COUNT(*) FROM health_records WHERE animal_id=?", (animal_id,)
            ).fetchone()[0], 1)
            self.assertEqual(get_db().execute(
                "SELECT diagnosis FROM health_records WHERE id=?", (record_id,)
            ).fetchone()["diagnosis"], "Private diagnosis")


if __name__ == "__main__":
    unittest.main()
