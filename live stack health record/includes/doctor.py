from database.db import get_db


def can_access_animal(animal, doctor_id):
    return animal["assigned_doctor_id"] == doctor_id


def set_animal_doctor(animal_id, doctor_id, assigned_by):
    db = get_db()
    animal = db.execute(
        "SELECT assigned_doctor_id FROM animals WHERE id=?",
        (animal_id,),
    ).fetchone()
    if not animal:
        return False
    if doctor_id is not None:
        doctor = db.execute(
            "SELECT id FROM users WHERE id=? AND role='doctor' AND active=1",
            (doctor_id,),
        ).fetchone()
        if not doctor:
            raise ValueError("The selected doctor is not active.")
    if animal["assigned_doctor_id"] == doctor_id:
        return True
    db.execute(
        """UPDATE doctor_assignments SET ended_at=datetime('now')
           WHERE animal_id=? AND ended_at IS NULL""",
        (animal_id,),
    )
    db.execute(
        "UPDATE animals SET assigned_doctor_id=? WHERE id=?",
        (doctor_id, animal_id),
    )
    if doctor_id is not None:
        db.execute(
            """INSERT INTO doctor_assignments
               (animal_id, doctor_id, assigned_by) VALUES (?, ?, ?)""",
            (animal_id, doctor_id, assigned_by),
        )
    return True


def deactivate_doctor_assignments(doctor_id):
    db = get_db()
    db.execute(
        """UPDATE doctor_assignments SET ended_at=datetime('now')
           WHERE doctor_id=? AND ended_at IS NULL""",
        (doctor_id,),
    )
    db.execute(
        "UPDATE animals SET assigned_doctor_id=NULL WHERE assigned_doctor_id=?",
        (doctor_id,),
    )
