from pathlib import Path

from flask import current_app, g


SCHEMA_PATH = Path(__file__).with_name("schema.sql")


def get_db():
    if "db" not in g:
        import sqlite3

        connection = sqlite3.connect(current_app.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA foreign_keys = ON")
        g.db = connection
    return g.db


def close_db(_error=None):
    connection = g.pop("db", None)
    if connection is not None:
        connection.close()


def init_db():
    try:
        schema = SCHEMA_PATH.read_text(encoding="utf-8")
    except OSError as error:
        current_app.logger.exception("Unable to read the SQLite schema.")
        raise RuntimeError("The database schema file could not be read.") from error
    get_db().executescript(schema)


def init_app(app):
    app.teardown_appcontext(close_db)
