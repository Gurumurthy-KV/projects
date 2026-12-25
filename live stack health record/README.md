# Livestock Health and Vaccination Tracker

## Run locally

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m flask --app app create-admin
python -m flask --app app run
```

The `create-admin` command securely prompts for the authorized Administrator's name, phone number, and password. Its email is fixed to `livestockadmin@gmail.com`. Public registration creates Owner accounts only; only the Administrator can create and manage Doctor accounts.

Alternatively, set `LIVESTOCK_ADMIN_PASSWORD` through a secure environment or secret manager before the first run to provision the Administrator. `LIVESTOCK_ADMIN_EMAIL`, if set, must match the fixed authorized email. Remove the password variable after provisioning. Set `LIVESTOCK_SECRET_KEY` to a random, persistent secret for any deployment; if omitted, the app generates an ephemeral key and existing sessions will be invalidated when the process restarts. Set `LIVESTOCK_COOKIE_SECURE=1` when serving over HTTPS. The SQLite database is created at `database/livestock.db`; `LIVESTOCK_DATABASE` can override its path.

Open `http://127.0.0.1:5000`. Install the test dependency and run the isolated tests with:

```powershell
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

The test module routes the Flask CLI app to a temporary database before import, skips legacy-account import and bootstrap-account provisioning, and each test case creates its own temporary database.

## Backend layout

- `config.py` reads the Flask secret, SQLite path, and secure-cookie setting from environment variables.
- `database/schema.sql` defines the SQLite tables and foreign keys; `database/db.py` opens connections with foreign-key enforcement and creates the schema automatically.
- `includes/auth.py`, `includes/owner.py`, `includes/doctor.py`, and `includes/admin.py` contain the shared authentication and role-specific access helpers.
- HTML pages and shared layout partials are rendered from `templates/`. CSS, JavaScript, and images are served from `assets/` through Flask's `static` endpoint.
- Authenticated role dashboards use the responsive shared navigation shell; `/profile` displays the signed-in account details.
- Routes are available both at their clean paths (such as `/login` and `/owner-dashboard`) and the existing `.html` paths used by the templates.

## Access model

- Owners can manage only their own animals, assign an active doctor directly, or request a doctor's acceptance.
- Doctors can access only animals assigned to them. Owners' requests grant no access until accepted.
- Only `livestockadmin@gmail.com` is authorized for Administrator access. The Administrator manages Doctor accounts and assignments; public signup creates Owner accounts only.
- Deactivating a doctor revokes animal assignments and cancels pending requests. Health and vaccination history remains associated with the original doctor.
- Owners and assigned doctors see separate lists and counts for vaccinations due within 30 days and overdue vaccinations; each list is restricted to their authorized animals.

SQLite relationships use foreign keys. Current and historical doctor assignments are recorded in `doctor_assignments`. Existing `database/users.json` accounts are imported once during database initialization; legacy bcrypt hashes are upgraded after a successful login.
