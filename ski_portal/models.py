"""Database models for the SKI School Management Ecosystem.

Everything goes through the SQLAlchemy ORM (parameterised queries only).
Passwords are stored twice on purpose:

* ``password_hash``  - one-way Werkzeug hash used for authentication.
* ``password_enc``   - Fernet-encrypted copy so the Admin can reveal a
  forgotten credential.  The key is derived from ``SECRET_KEY`` and the
  column is only ever decrypted inside admin-only routes.
"""
from datetime import date, datetime

from flask_login import UserMixin
from flask_sqlalchemy import SQLAlchemy
from werkzeug.security import check_password_hash, generate_password_hash

db = SQLAlchemy()

SCHOOL_NAME = "Shahbaz's Knowledge Inn"
SCHOOL_SHORT = "SKI"

# The school runs from Play group to Class 12.
CLASS_OPTIONS = ["Play", "Nursery", "Prep"] + [f"Class {i}" for i in range(1, 13)]   # exactly 15 classes, in order

# The first admin (created on first launch) is the Main Admin.
MAIN_ADMIN_UID = "SKI-A-0001"

GRADES = [(90, "A+"), (80, "A"), (75, "B+"), (70, "B"), (65, "C+"), (60, "C"), (50, "D")]


def grade_for(pct):
    if pct is None:
        return "-"
    return next((g for threshold, g in GRADES if pct >= threshold), "F")


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    uid = db.Column(db.String(20), unique=True, nullable=False, index=True)
    full_name = db.Column(db.String(100), nullable=False)
    role = db.Column(db.String(10), nullable=False, index=True)  # admin | teacher | student
    class_name = db.Column(db.String(30))
    roll_no = db.Column(db.Integer)
    photo = db.Column(db.String(80))

    password_hash = db.Column(db.String(255), nullable=False)
    password_enc = db.Column(db.Text)

    # student: monthly fee | teacher: monthly salary (PKR)
    fee = db.Column(db.Integer, nullable=False, default=0)
    charges = db.Column(db.Integer, nullable=False, default=0)
    paid = db.Column(db.Integer, nullable=False, default=0)

    active = db.Column(db.Boolean, nullable=False, default=True)
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.now)

    @property
    def is_active(self):  # Flask-Login honour this flag
        return bool(self.active)

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        try:
            return check_password_hash(self.password_hash, password)
        except (ValueError, TypeError):
            return False

    @property
    def is_main_admin(self):
        return self.role == "admin" and self.uid == MAIN_ADMIN_UID

    @property
    def due(self):
        return (self.fee or 0) + (self.charges or 0)

    @property
    def pending(self):
        return max(self.due - (self.paid or 0), 0)

    @property
    def initial(self):
        return (self.full_name or "?").strip()[:1].upper()

    @property
    def greeting_name(self):
        """First name without titles such as Sir, Miss or Dr."""
        if self.role == "admin":
            return "Admin"
        titles = {"mr", "mrs", "ms", "miss", "sir", "madam", "ma'am", "dr", "prof", "professor"}
        parts = [part for part in (self.full_name or "").split() if part]
        while parts and parts[0].strip(".").lower() in titles:
            parts.pop(0)
        return parts[0].rstrip(".") if parts else "there"

    def __repr__(self):  # pragma: no cover - debugging helper
        return f"<User {self.uid} {self.role}>"


class ClassFee(db.Model):
    __tablename__ = "class_fee"

    class_name = db.Column(db.String(30), primary_key=True)
    fee = db.Column(db.Integer, nullable=False, default=0)


class TeacherClass(db.Model):
    """Which classes a teacher is allowed to see / mark."""

    __tablename__ = "teacher_class"

    teacher_id = db.Column(db.Integer, db.ForeignKey("users.id"), primary_key=True)
    class_name = db.Column(db.String(30), primary_key=True)


class Attendance(db.Model):
    __tablename__ = "attendance"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    day = db.Column(db.Date, nullable=False, index=True)
    status = db.Column(db.String(10), nullable=False)  # present | absent
    marked_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    updated_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    student = db.relationship("User", foreign_keys=[user_id])
    marker = db.relationship("User", foreign_keys=[marked_by])

    __table_args__ = (db.UniqueConstraint("user_id", "day", name="uq_attendance_user_day"),)


class Exam(db.Model):
    __tablename__ = "exam"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(120), nullable=False)
    subject = db.Column(db.String(60), nullable=False)
    class_name = db.Column(db.String(30), nullable=False, index=True)
    day = db.Column(db.Date, nullable=False, default=date.today)
    total = db.Column(db.Integer, nullable=False, default=100)
    teacher_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    teacher = db.relationship("User", foreign_keys=[teacher_id])


class ExamMark(db.Model):
    __tablename__ = "exam_mark"

    id = db.Column(db.Integer, primary_key=True)
    exam_id = db.Column(db.Integer, db.ForeignKey("exam.id"), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    marks = db.Column(db.Float)
    remarks = db.Column(db.String(255))
    updated_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    exam = db.relationship("Exam", backref=db.backref("marks", cascade="all, delete-orphan"))
    student = db.relationship("User", foreign_keys=[user_id])

    __table_args__ = (db.UniqueConstraint("exam_id", "user_id", name="uq_mark_exam_user"),)

    @property
    def pct(self):
        if self.marks is None or not self.exam or not self.exam.total:
            return None
        return round(self.marks / self.exam.total * 100)

    @property
    def grade(self):
        return grade_for(self.pct)


class Diary(db.Model):
    """Teacher diary, homework and personal messages."""

    __tablename__ = "diary"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    body = db.Column(db.Text, nullable=False)
    kind = db.Column(db.String(12), nullable=False, default="diary")  # diary | homework | message
    class_name = db.Column(db.String(30), index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), index=True)  # individual student
    author_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    author = db.relationship("User", foreign_keys=[author_id])
    student = db.relationship("User", foreign_keys=[user_id])


class Announcement(db.Model):
    __tablename__ = "announcement"

    id = db.Column(db.Integer, primary_key=True)
    title = db.Column(db.String(150), nullable=False)
    body = db.Column(db.Text, nullable=False)
    audience = db.Column(db.String(10), nullable=False)  # all | class | teachers | user
    target = db.Column(db.String(30))  # class name or user uid
    priority = db.Column(db.String(10), nullable=False, default="normal")
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class AnnouncementRead(db.Model):
    __tablename__ = "announcement_read"

    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), primary_key=True)
    announcement_id = db.Column(db.Integer, db.ForeignKey("announcement.id"), primary_key=True)


class Salary(db.Model):
    __tablename__ = "salary"

    id = db.Column(db.Integer, primary_key=True)
    teacher_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    month = db.Column(db.String(7), nullable=False, index=True)  # YYYY-MM
    amount = db.Column(db.Integer, nullable=False, default=0)
    status = db.Column(db.String(10), nullable=False, default="pending")  # paid | pending
    paid_on = db.Column(db.Date)
    updated_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow, onupdate=datetime.utcnow)

    teacher = db.relationship("User", foreign_keys=[teacher_id])

    __table_args__ = (db.UniqueConstraint("teacher_id", "month", name="uq_salary_teacher_month"),)


class Payment(db.Model):
    __tablename__ = "payment"

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    amount = db.Column(db.Integer, nullable=False)
    note = db.Column(db.String(150))
    paid_on = db.Column(db.Date, nullable=False, default=date.today)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)

    student = db.relationship("User", foreign_keys=[user_id])


class SiteSetting(db.Model):
    """Small key/value store (e.g. the school website address used by the Main Admin's "My Website" button)."""

    __tablename__ = "site_setting"

    key = db.Column(db.String(40), primary_key=True)
    value = db.Column(db.String(300))


class UserSession(db.Model):
    """Server-side record of every signed-in browser. The cookie carries only a random token; the
    database stores just its SHA-256 hash, so a leaked database cannot be replayed as a cookie."""

    __tablename__ = "user_session"

    id = db.Column(db.Integer, primary_key=True)
    sid_hash = db.Column(db.String(64), unique=True, nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey("user.id"), nullable=False, index=True)
    role = db.Column(db.String(10), nullable=False)
    ua_hash = db.Column(db.String(64), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.now)
    last_seen = db.Column(db.DateTime, nullable=False, default=datetime.now)
