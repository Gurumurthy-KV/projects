from database.db import get_db


def get_owned_animal(animal_id, owner_id):
    return get_db().execute(
        """SELECT id, owner_id, assigned_doctor_id FROM animals
           WHERE id=? AND owner_id=?""",
        (animal_id, owner_id),
    ).fetchone()


def owns_animal(animal, owner_id):
    return animal["owner_id"] == owner_id
