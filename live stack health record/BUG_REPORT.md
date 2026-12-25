# Bug Report and Resolutions

**Date:** 2026-12-22

## Fixed

| ID | Severity | Issue | Resolution | Verification |
|---|---|---|---|---|
| BUG-01 | High | `config.py` used the publicly known `local-development-key-change-me` as Flask's fallback `SECRET_KEY`, permitting session forgery if deployed with the default. | Generate a cryptographically random ephemeral fallback; warn when no persistent `LIVESTOCK_SECRET_KEY` is configured and document deployment setup. | Regression test verifies the public key is not used; full suite passed. |
| BUG-02 | Medium | CSV cells beginning with whitespace followed by a spreadsheet formula could bypass the existing formula-prefix check. | Neutralize formula prefixes after leading whitespace and control characters in `safe_csv_value`. | Regression subtests cover `=`, `+`, `-`, and `@` formulas with whitespace prefixes. |
| BUG-03 | Medium | Vaccination due date equal to today was displayed as “Upcoming” on the vaccination register, unlike the report's “Due” status. | Changed the status comparison to include today's date. | Reproduced with a failing due-today regression test, fixed, then passed in the full suite. |
| BUG-04 | Medium | `date.fromisoformat` accepted alternate ISO forms such as `2024-W01-1`; stored text then did not use the app's canonical `YYYY-MM-DD` ordering. | Require the parsed date's `isoformat()` value to match the submitted string. | Health and vaccination submissions reject the alternate form. |
| BUG-05 | Medium | Animal weight validation accepted zero, although zero is not a meaningful measured livestock weight. | Reject zero when a weight is supplied and set the input minimum to `0.1`. | Regression coverage rejects zero and accepts a positive fractional value. |
| BUG-06 | Low | Administrators could reach read-only health, vaccination, and report views only by URL; the dashboard had no corresponding navigation or account filters. | Added admin navigation and server-side account search, role, and activation filters. | Flask-client tests and browser dashboard check passed. |
| BUG-07 | Low | The browser requested a favicon and received HTTP 404. | Added and linked an SVG favicon. | Browser observed the favicon asset returning HTTP 200 with no failed responses. |
| BUG-08 | Medium | Importing the Flask app during test collection could initialize a database and bring in legacy accounts or bootstrap-admin credentials. | Route test import to a temporary database; skip legacy import and bootstrap provisioning for test apps; restore environment variables afterward. | Regression tests verify test databases contain neither imported legacy accounts nor bootstrap accounts. |

## Security Checks

- SQL-injection-shaped login/search inputs did not bypass authentication or data scoping.
- Jinja autoescaping rendered script-like animal names as text.
- POST requests without a valid CSRF token were rejected.
- Owner-to-owner and doctor-to-doctor access attempts were denied.
- Passwords were stored as hashes; legacy bcrypt hashes are upgraded after successful login.
- Admin registration through public signup was rejected.
- Queries inspected for the covered workflows use SQLite parameter binding.

## Remaining Risks / Product Decisions

| ID | Priority | Observation |
|---|---|---|
| OPEN-01 | Medium | There is no timed idle-session expiry; sessions expire when the browser session ends or the user logs out. Define a timeout if one is required. |
| OPEN-02 | Medium | Login rate limiting or lockout is not implemented. Consider adding protection against repeated password guessing before public deployment. |
| OPEN-03 | Medium | A persistent `LIVESTOCK_SECRET_KEY` is required for stable sessions across restarts/workers. `LIVESTOCK_COOKIE_SECURE=1` should be set behind HTTPS. |
| OPEN-04 | Low | Exact duplicate vaccinations are allowed. Decide whether same-animal/same-vaccine/same-date duplicates should be blocked or retained as valid repeat doses. |
| OPEN-05 | Low | The browser check covered public home and admin pages; the remaining role flows were tested through Flask's test client, not a full interactive browser run. |

No unresolved Python syntax errors or failing automated tests remain in the final run. Pylance reports only unused parameters required by Flask/SQLite teardown callback signatures.
