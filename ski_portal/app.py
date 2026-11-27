"""SKI School Management Ecosystem — single Flask application.

Admin, Teacher and Student portals share one database and one login door.
Role is derived from the ID prefix stored in the database:

    SKI-A-####  -> admin
    SKI-T-####  -> teacher
    SKI-S-####  -> student

Security highlights
--------------------
* Strict database authentication, no guest / demo bypass.
* Werkzeug password hashing + Fernet-encrypted credential copy for Admin.
* CSRF protection on every form, HttpOnly session cookies, rate limiting,
  account lockout and role-based access control on every route.
* SQLAlchemy ORM only (no raw SQL), Jinja auto-escaping + input sanitising.
"""
import base64
import csv
import hashlib
import io
import os
import re
import secrets
import sys
import uuid
from datetime import date, datetime, timedelta
from functools import wraps
from urllib.parse import urlparse

import click
from cryptography.fernet import Fernet, InvalidToken
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template, request,
                   send_from_directory, session, url_for)
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_login import (LoginManager, current_user, login_required,
                         login_user, logout_user)
from flask_migrate import Migrate
from flask_wtf import CSRFProtect, FlaskForm
from flask_wtf.csrf import CSRFError
from flask_wtf.file import FileAllowed, FileField, FileRequired
from PIL import Image
from sqlalchemy import Integer, case, cast, event, func, or_
from sqlalchemy.engine import Engine
from sqlalchemy.exc import IntegrityError
from wtforms import PasswordField, StringField
from wtforms.validators import DataRequired, Length
from werkzeug.security import check_password_hash, generate_password_hash

from models import (CLASS_OPTIONS, SCHOOL_NAME, SCHOOL_SHORT, Announcement,
                    AnnouncementRead, Attendance, ClassFee, Diary, Exam,
                    ExamMark, MAIN_ADMIN_UID, Payment, Salary, SiteSetting,
                    TeacherClass, User, UserSession, db)

# --------------------------------------------------------------------------- config
BASE = os.path.abspath(os.path.dirname(__file__))
INSTANCE = os.path.join(BASE, "instance")
os.makedirs(INSTANCE, exist_ok=True)
os.makedirs(os.path.join(BASE, "uploads"), exist_ok=True)

PROD = os.environ.get("SKI_ENV") == "production"


def _load_secret_key():
    env_key = os.environ.get("SECRET_KEY")
    if env_key:
        return env_key
    if PROD:
        raise RuntimeError("SECRET_KEY must be set when SKI_ENV=production")
    path = os.path.join(INSTANCE, "secret_key")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            key = fh.read().strip()
            if key:
                return key
    key = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(key)
    return key


app = Flask(__name__, instance_path=INSTANCE)
app.config.update(
    SECRET_KEY=_load_secret_key(),
    SQLALCHEMY_DATABASE_URI=os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(INSTANCE, "ski.db")
    ),
    SQLALCHEMY_TRACK_MODIFICATIONS=False,
    SQLALCHEMY_ENGINE_OPTIONS={"pool_pre_ping": True, "pool_size": 20, "max_overflow": 20, "pool_recycle": 1800},
    SESSION_COOKIE_NAME="__Host-ski_session" if PROD else "ski_session",   # __Host- = Secure, path "/", no domain
    SESSION_COOKIE_HTTPONLY=True,        # JavaScript / XSS can never read the session cookie
    SESSION_COOKIE_SAMESITE="Lax",       # cookie is not sent on cross-site POSTs (CSRF defence in depth)
    SESSION_COOKIE_SECURE=PROD,          # HTTPS-only in production (SKI_ENV=production)
    SESSION_COOKIE_PATH="/",
    REMEMBER_COOKIE_HTTPONLY=True,
    REMEMBER_COOKIE_SECURE=PROD,
    REMEMBER_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=int(os.environ.get("SESSION_MAX_HOURS", "8"))),
    WTF_CSRF_SSL_STRICT=PROD,
    MAX_CONTENT_LENGTH=2 * 1024 * 1024,
    UPLOAD_DIR=os.path.join(BASE, "uploads"),
    WTF_CSRF_TIME_LIMIT=8 * 3600,          # tokens expire (anti-replay); forms left open for 8h must be reloaded
)

db.init_app(app)


@event.listens_for(Engine, "connect")
def _sqlite_pragmas(dbapi_conn, _record):
    """SQLite: WAL lets many readers work while one writer saves, so 100+ users never block each other."""
    if dbapi_conn.__class__.__module__.startswith("sqlite3"):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA journal_mode=WAL")
        cur.execute("PRAGMA synchronous=NORMAL")
        cur.execute("PRAGMA busy_timeout=20000")
        cur.close()


Migrate(app, db)
CSRFProtect(app)
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["2000 per minute"],   # generous: a whole school can share one router/IP
    storage_uri=os.environ.get("RATELIMIT_STORAGE_URI", "memory://"),
)
@limiter.request_filter
def _static_is_free():
    return request.endpoint == "static"


login_manager = LoginManager(app)
login_manager.login_view = "login"
login_manager.login_message = "Please sign in to continue."
login_manager.login_message_category = "error"
login_manager.session_protection = "strong"


def deny_unauthenticated():
    """Fail closed: no page content, no data. Browsers go to the login page, API-style calls get 401."""
    wants_json = request.path.startswith("/api/") or request.accept_mimetypes.best == "application/json"
    if wants_json or request.method not in ("GET", "HEAD"):
        resp = jsonify(error="authentication required") if wants_json else app.response_class("Authentication required", 401)
        resp.status_code = 401
        return resp
    target = safe_next(request.full_path.rstrip("?"))
    return redirect(url_for("login", next=target) if target and target != "/" else url_for("login"))


login_manager.unauthorized_handler(deny_unauthenticated)


@login_manager.user_loader
def load_user(user_id):
    try:
        return db.session.get(User, int(user_id))
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- security helpers
UID_RE = re.compile(r"^SKI-([AST])-(\d{4,6})$")
ROLE_BY_LETTER = {"A": "admin", "T": "teacher", "S": "student"}
ROLE_PREFIX = {"admin": "A", "teacher": "T", "student": "S"}
ROLE_LABEL = {"admin": "Administrator", "teacher": "Teacher", "student": "Student"}

_fernet = None


def _credential_cipher():
    global _fernet
    if _fernet is None:
        digest = hashlib.sha256(("SKI-PASS-V1:" + app.config["SECRET_KEY"]).encode()).digest()
        _fernet = Fernet(base64.urlsafe_b64encode(digest))
    return _fernet


def encrypt_password(password):
    return _credential_cipher().encrypt(password.encode()).decode()


def reveal_password(user):
    """Admin-only helper: returns the exact generated password."""
    if not user or not user.password_enc:
        return None
    try:
        return _credential_cipher().decrypt(user.password_enc.encode()).decode()
    except (InvalidToken, ValueError):
        return None


def set_credentials(user, password):
    user.set_password(password)
    user.password_enc = encrypt_password(password)
    if user.id is not None:                       # password changed: every existing session is void
        revoke_user_sessions(user.id)


def role_from_uid(uid):
    match = UID_RE.match(uid or "")
    return ROLE_BY_LETTER[match.group(1)] if match else None


def new_uid(role):
    """Next free ID for the role (SKI-S-9001, 9002 ... up to 6 digits). The UNIQUE column constraint
    is the final guard; creators retry on IntegrityError so two admins saving at once never collide."""
    prefix = f"SKI-{ROLE_PREFIX[role]}-"
    start = {"admin": 1001, "teacher": 5001, "student": 9001}[role]
    top = (
        db.session.query(func.max(cast(func.substr(User.uid, len(prefix) + 1), Integer)))
        .filter(User.role == role, User.uid.like(prefix + "%"))
        .scalar()
    )
    number = max(start, (top or 0) + 1)
    if role != "admin" and number > 999999:
        raise RuntimeError("ID range exhausted")
    return f"{prefix}{number:04d}"


def next_roll_no(class_name):
    top = db.session.query(func.max(User.roll_no)).filter(User.role == "student", User.class_name == class_name).scalar()
    return (top or 0) + 1


def gen_password(length=12):
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    while True:
        value = "".join(secrets.choice(alphabet) for _ in range(length))
        if any(c.islower() for c in value) and any(c.isupper() for c in value) and any(c.isdigit() for c in value):
            return value


_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
_DANGEROUS_TAG_RE = re.compile(
    r"<\s*/?\s*(script|iframe|object|embed|style|link|meta|svg|math)\b[^>]*>", re.I
)
_EVENT_ATTR_RE = re.compile(r"\son\w+\s*=\s*(?:\"[^\"]*\"|'[^']*'|[^\s>]+)", re.I)


def clean_text(value, limit=2000):
    """Defence-in-depth sanitiser for free-text fields (diary, notices...).

    Jinja auto-escaping is still the primary XSS defence; this removes control
    characters and obvious script/event payloads before storage.
    """
    text = _CTRL_RE.sub("", (value or "")).strip()
    text = _DANGEROUS_TAG_RE.sub("", text)
    text = _EVENT_ATTR_RE.sub("", text)
    return text[:limit]


def form_text(name, limit=100):
    return clean_text(request.form.get(name, ""), limit)


def form_int(name, low=0, high=10_000_000):
    raw = (request.form.get(name) or "").strip()
    if raw == "":
        return None
    try:
        value = int(float(raw))
    except (TypeError, ValueError, OverflowError):
        return None
    return value if low <= value <= high else None


def parse_day(raw, fallback=None):
    try:
        return datetime.strptime(raw or "", "%Y-%m-%d").date()
    except (TypeError, ValueError):
        return fallback


def parse_month(raw, fallback=None):
    try:
        return datetime.strptime(raw or "", "%Y-%m").strftime("%Y-%m")
    except (TypeError, ValueError):
        return fallback


def safe_next(target):
    """Only allow same-site relative redirects (no open redirect)."""
    if not target:
        return None
    parsed = urlparse(target)
    if parsed.scheme or parsed.netloc or not target.startswith("/"):
        return None
    return target


def roles(*allowed):
    def decorator(view):
        @wraps(view)
        @login_required
        def wrapped(*args, **kwargs):
            if current_user.role not in allowed:
                abort(403)
            return view(*args, **kwargs)

        wrapped.allowed_roles = frozenset(allowed)      # re-checked by guard_request()
        return wrapped

    return decorator


def main_admin_only(view):
    """Only the Main (first) Admin. Second admins, teachers, students and guests are refused."""
    @wraps(view)
    @login_required
    def wrapped(*args, **kwargs):
        if current_user.role != "admin" or not current_user.is_main_admin:
            abort(403)
        return view(*args, **kwargs)

    wrapped.allowed_roles = frozenset({"admin"})
    wrapped.main_only = True
    return wrapped


# --------------------------------------------------------------------------- server-side sessions
IDLE_TIMEOUT = timedelta(minutes=int(os.environ.get("SESSION_IDLE_MINUTES", "30")))
ABSOLUTE_TIMEOUT = timedelta(hours=int(os.environ.get("SESSION_MAX_HOURS", "8")))
MAX_SESSIONS_PER_USER = 5


def _hash(value):
    return hashlib.sha256((value or "").encode("utf-8")).hexdigest()


def start_session(user):
    """Create a fresh random session token (never reused, so no session fixation) and remember its hash."""
    now = datetime.now()
    sid = secrets.token_urlsafe(48)
    db.session.add(UserSession(sid_hash=_hash(sid), user_id=user.id, role=user.role,
                               ua_hash=_hash(request.headers.get("User-Agent", "")), created_at=now, last_seen=now))
    UserSession.query.filter(UserSession.last_seen < now - ABSOLUTE_TIMEOUT).delete(synchronize_session=False)
    db.session.commit()
    keep = [r.id for r in UserSession.query.filter_by(user_id=user.id).order_by(UserSession.id.desc()).limit(MAX_SESSIONS_PER_USER)]
    UserSession.query.filter(UserSession.user_id == user.id, ~UserSession.id.in_(keep)).delete(synchronize_session=False)
    db.session.commit()
    session["sid"] = sid


def revoke_user_sessions(user_id):
    """Immediately end every signed-in browser/device of this user."""
    UserSession.query.filter_by(user_id=user_id).delete(synchronize_session=False)


def _session_is_valid(user):
    """Integrity + expiry + account/role status, checked on EVERY request. Any doubt = invalid."""
    sid = session.get("sid")
    if not isinstance(sid, str) or not 20 <= len(sid) <= 120:
        return False
    record = UserSession.query.filter_by(sid_hash=_hash(sid)).first()
    if record is None or record.user_id != user.id:
        return False
    now = datetime.now()
    expired = now - record.created_at > ABSOLUTE_TIMEOUT or now - record.last_seen > IDLE_TIMEOUT
    tampered = record.ua_hash != _hash(request.headers.get("User-Agent", ""))      # cookie moved to another browser
    revoked = (not user.is_active) or user.role != record.role                   # deactivated / role changed
    if expired or tampered or revoked:
        db.session.delete(record)
        db.session.commit()
        return False
    if (now - record.last_seen).total_seconds() > 60:        # touch at most once a minute (cheap under load)
        record.last_seen = now
        db.session.commit()
    g.sid_hash = record.sid_hash
    return True


PUBLIC_ENDPOINTS = frozenset({"login", "static"})            # everything else needs a valid session
PREFIX_ROLES = {"/admin": {"admin"}, "/teacher": {"teacher"}, "/student": {"student"}}


def guard_request():
    """Runs before every request (before CSRF too). Default-deny: unknown endpoint, missing session,
    expired session or wrong role => nothing is rendered."""
    endpoint = request.endpoint
    if endpoint in PUBLIC_ENDPOINTS:
        return None
    authed = current_user.is_authenticated
    if authed and not _session_is_valid(current_user._get_current_object()):
        logout_user()
        session.clear()
        authed = False
        if request.method == "GET":
            flash("Your session has ended. Please sign in again.", "error")
    if not authed:
        return deny_unauthenticated()
    view = app.view_functions.get(endpoint)
    allowed = getattr(view, "allowed_roles", None)
    if allowed is not None and current_user.role not in allowed:
        abort(403)
    for prefix, prefix_roles in PREFIX_ROLES.items():            # URL-prefix rule as a second, independent lock
        if request.path == prefix or request.path.startswith(prefix + "/"):
            if current_user.role not in prefix_roles:
                abort(403)
    if getattr(view, "main_only", False) and not current_user.is_main_admin:
        abort(403)
    return None


app.before_request_funcs.setdefault(None, []).insert(0, guard_request)   # first in line, ahead of CSRF


# --------------------------------------------------------------------------- template helpers
def money(value):
    return f"Rs {int(value or 0):,}"


def fmt_day(value, pattern="%d %b %Y"):
    return value.strftime(pattern) if value else "—"


def fmt_dt(value, pattern="%d %b %Y, %I:%M %p"):
    return value.strftime(pattern) if value else "—"


def class_sort_key(name):
    try:
        return CLASS_OPTIONS.index(name)
    except ValueError:
        return 99


def month_label(month):
    try:
        return datetime.strptime(month, "%Y-%m").strftime("%B %Y")
    except (TypeError, ValueError):
        return month or "—"


def current_month():
    return date.today().strftime("%Y-%m")


def created_day(value):
    """Date an account (or any datetime) was created. Nothing may be recorded before it."""
    stamp = getattr(value, "created_at", value)
    return stamp.date() if stamp else date.min


def recent_months(count=6, since=None):
    """Newest-first month keys, never earlier than the month of `since` (the account's creation)."""
    floor = since.strftime("%Y-%m") if since else None
    months, cursor = [], date.today().replace(day=1)
    for _ in range(count):
        key = cursor.strftime("%Y-%m")
        if floor and key < floor:
            break
        months.append(key)
        cursor = (cursor - timedelta(days=1)).replace(day=1)
    return months or [current_month()]


def teacher_class_names(teacher=None):
    """Teachers lecture across classes, so all 15 classes are available to them (Play ... Class 12)."""
    return list(CLASS_OPTIONS)


def all_classes():
    names = {name for (name,) in db.session.query(User.class_name).filter(User.role == "student")}
    names |= {row.class_name for row in ClassFee.query}
    return sorted({name for name in names if name}, key=class_sort_key)


def teacher_class_names_all():
    return [name for (name,) in db.session.query(TeacherClass.class_name).distinct()]


def students_in(class_name):
    return (
        User.query.filter_by(role="student", class_name=class_name)
        .order_by(User.full_name)
        .all()
    )


def students_for_teacher(teacher):
    names = teacher_class_names(teacher)
    if not names:
        return []
    return (
        User.query.filter(User.role == "student", User.class_name.in_(names))
        .order_by(User.class_name, User.full_name)
        .all()
    )


def require_class_access(class_name):
    if current_user.role == "admin":
        return
    if class_name not in teacher_class_names(current_user):
        abort(403)


def require_student_access(student):
    if student is None or student.role != "student":
        abort(404)
    require_class_access(student.class_name)


def visible_notices():
    conditions = [Announcement.audience == "all", 
                  (Announcement.audience == "user") & (Announcement.target == current_user.uid)]
    if current_user.role == "student":
        conditions.append(
            (Announcement.audience == "class") & (Announcement.target == current_user.class_name)
        )
    if current_user.role == "teacher":
        conditions.append(Announcement.audience == "teachers")
    return Announcement.query.filter(or_(*conditions))


def unread_notice_count():
    if not current_user.is_authenticated or current_user.role == "admin":
        return 0
    read_ids = db.session.query(AnnouncementRead.announcement_id).filter_by(user_id=current_user.id)
    return visible_notices().filter(~Announcement.id.in_(read_ids)).count()


NAV_ITEMS = {
    "admin": [
        ("admin_home", "Dashboard", "home"),
        ("admin_students", "Students", "users"),
        ("admin_user_new", "Add student", "plus"),
        ("admin_lookup", "Student lookup", "search"),
        ("admin_teacher_attendance", "Teacher attendance", "calendar"),
        ("admin_fees", "Student fees", "wallet"),
        ("admin_teachers", "Teachers", "teacher"),
        ("admin_salaries", "Teacher salaries", "cash"),
        ("admin_class_fees", "Class fees", "tag"),
        ("admin_notices", "Announcements", "bell"),
        ("admin_admins", "Admins", "lock"),
        ("admin_website", "My Website", "globe"),
        ("settings", "Settings", "gear"),
    ],
    "teacher": [
        ("teacher_home", "Dashboard", "home"),
        ("teacher_classes", "My classes", "users"),
        ("teacher_attendance", "Attendance", "calendar"),
        ("teacher_exams", "Tests & marks", "chart"),
        ("teacher_diary", "Diary & messages", "book"),
        ("teacher_salary", "My salary", "cash"),
        ("notices", "Announcements", "bell"),
        ("settings", "Settings", "gear"),
    ],
    "student": [
        ("student_home", "Dashboard", "home"),
        ("student_attendance", "Attendance", "calendar"),
        ("student_results", "Results", "chart"),
        ("student_tests", "My tests", "book"),
        ("student_diary", "Diary & homework", "book"),
        ("student_fees", "My fees", "wallet"),
        ("notices", "Announcements", "bell"),
        ("settings", "Settings", "gear"),
    ],
}

# Pages only the Main (first) Admin may open or even see in the menu.
MAIN_ONLY = {"admin_teachers", "admin_salaries", "admin_class_fees", "admin_notices", "admin_admins", "admin_website"}

NAV_GROUPS = {
    "admin_lookup": {"admin_lookup_student"},
    "teacher_classes": {"teacher_students", "teacher_student"},
    "teacher_attendance": {"teacher_attendance_history"},
    "teacher_exams": {"teacher_exam_new", "teacher_exam"},
}

ROLE_TITLES = {
    "admin": "Admin portal",
    "teacher": "Teacher portal",
    "student": "Student portal",
}


def build_nav():
    endpoint = request.endpoint
    items = []
    for target, label, icon in NAV_ITEMS[current_user.role]:
        if target in MAIN_ONLY and not current_user.is_main_admin:
            continue
        active = endpoint == target or endpoint in NAV_GROUPS.get(target, set())
        items.append(
            {
                "label": label,
                "icon": icon,
                "active": active,
                "url": url_for(target),
                "badge": unread_notice_count() if target == "notices" else 0,
            }
        )
    return items


@app.context_processor
def inject_globals():
    data = {
        "school": SCHOOL_NAME,
        "school_short": SCHOOL_SHORT,
        "class_options": CLASS_OPTIONS,
        "today": date.today(),
        "role_titles": ROLE_TITLES,
    }
    if current_user.is_authenticated:
        data["nav"] = build_nav()
        data["role_title"] = ROLE_TITLES.get(current_user.role, "Portal")
    return data


@app.template_filter("money")
def money_filter(value):
    return money(value)


@app.template_filter("dmy")
def dmy_filter(value, pattern="%d %b %Y"):
    return fmt_day(value, pattern)


@app.template_filter("dt")
def dt_filter(value, pattern="%d %b %Y, %I:%M %p"):
    return fmt_dt(value, pattern)


@app.template_filter("monthname")
def monthname_filter(value):
    return month_label(value)


# --------------------------------------------------------------------------- stats helpers
WEEKLY_OFF = {6}          # Sunday (Mon=0 ... Sun=6). Add 4 for a Friday-off school.


def school_days(start, end_exclusive, since=None):
    """Number of school days in [start, end_exclusive), never counting future days or days before `since`
    (the date the account was created: history starts from the moment the record exists)."""
    if since and since > start:
        start = since
    stop = min(end_exclusive, date.today() + timedelta(days=1))
    if stop <= start:
        return 0
    days = (stop - start).days
    full, extra = divmod(days, 7)
    off = full * len(WEEKLY_OFF) + sum(1 for i in range(extra) if (start + timedelta(days=i)).weekday() in WEEKLY_OFF)
    return days - off


def _pct(present, total_marked, expected):
    denom = max(expected, total_marked)       # one marked day out of 20 school days = 5%, not 100%
    return min(round(present / denom * 100), 100) if denom else 0


def month_stats(user_id, year=None, month=None, today=None, as_of=None):
    """Attendance for ONE calendar month. Percentage = present / school days elapsed in that month
    (up to `as_of` if given). A new month starts at 0% automatically."""
    today = today or date.today()
    year = year or today.year
    month = month or today.month
    start = date(year, month, 1)
    end = date(year + (month == 12), month % 12 + 1, 1)
    upto = min(end, as_of + timedelta(days=1)) if as_of else end
    rows = (
        db.session.query(Attendance.status, func.count(Attendance.id))
        .filter(Attendance.user_id == user_id, Attendance.day >= start, Attendance.day < end)
        .group_by(Attendance.status).all()
    )
    counts = dict(rows)
    present, absent = counts.get("present", 0), counts.get("absent", 0)
    expected = school_days(start, upto)
    return {
        "present": present,
        "absent": absent,
        "total": present + absent,
        "expected": expected,
        "pct": _pct(present, present + absent, expected),
        "label": start.strftime("%B %Y"),
    }


def attendance_range_stats(user_ids, start, end):
    """Class-level stats for [start, end): present / (students x school days elapsed)."""
    if not user_ids:
        return {"present": 0, "absent": 0, "total": 0, "pct": 0, "expected": 0}
    rows = (
        db.session.query(Attendance.status, func.count(Attendance.id))
        .filter(Attendance.user_id.in_(user_ids), Attendance.day >= start, Attendance.day < end)
        .group_by(Attendance.status).all()
    )
    counts = dict(rows)
    present, absent = counts.get("present", 0), counts.get("absent", 0)
    expected = school_days(start, end) * len(user_ids)
    return {"present": present, "absent": absent, "total": present + absent, "expected": expected,
            "pct": _pct(present, present + absent, expected)}


def student_progress(user_id):
    rows = (
        db.session.query(
            Exam.subject,
            func.avg(ExamMark.marks * 100.0 / Exam.total),
            func.count(ExamMark.id),
        )
        .join(ExamMark, ExamMark.exam_id == Exam.id)
        .filter(ExamMark.user_id == user_id, ExamMark.marks.isnot(None), Exam.total > 0)
        .group_by(Exam.subject)
        .order_by(func.avg(ExamMark.marks * 100.0 / Exam.total).desc())
        .all()
    )
    return [
        {"subject": subject, "pct": round(float(avg or 0)), "count": count}
        for subject, avg, count in rows
    ]


def student_result_rows(user_id):
    return (
        ExamMark.query.join(Exam, Exam.id == ExamMark.exam_id)
        .filter(ExamMark.user_id == user_id, ExamMark.marks.isnot(None))
        .order_by(Exam.day.desc(), Exam.id.desc())
        .all()
    )


def student_payments(user_id, limit=None):
    query = Payment.query.filter_by(user_id=user_id).order_by(Payment.paid_on.desc(), Payment.id.desc())
    return query.limit(limit).all() if limit else query.all()


def record_payment(student, amount, note=""):
    room = max(student.due - (student.paid or 0), 0)
    if amount <= 0 or room <= 0:
        return 0
    applied = min(int(amount), room)
    student.paid = (student.paid or 0) + applied
    db.session.add(
        Payment(
            user_id=student.id,
            amount=applied,
            note=clean_text(note, 150),
            created_by=current_user.id,
        )
    )
    return applied


def teacher_salary_rows(teacher, months=12):
    month_list = recent_months(months, since=teacher.created_at)
    records = {
        row.month: row
        for row in Salary.query.filter(Salary.teacher_id == teacher.id, Salary.month.in_(month_list))
    }
    rows = []
    for month in month_list:
        record = records.get(month)
        rows.append(
            {
                "month": month,
                "label": month_label(month),
                "amount": record.amount if record else teacher.fee,
                "status": record.status if record else "pending",
                "paid_on": record.paid_on if record else None,
            }
        )
    return rows


# --------------------------------------------------------------------------- auth
class LoginForm(FlaskForm):
    uid = StringField("ID", validators=[DataRequired(), Length(max=30)])
    password = PasswordField("Password", validators=[DataRequired(), Length(max=128)])


DUMMY_HASH = generate_password_hash("ski-dummy-password")


@app.route("/login", methods=["GET", "POST"])
@limiter.limit("120 per minute; 1500 per hour", methods=["POST"])   # per-ACCOUNT lockout below stops guessing
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))

    form = LoginForm()
    error = None
    if request.method == "POST":
        if not form.validate_on_submit():
            error = "Invalid ID or Password."
        else:
            raw = (form.uid.data or "").strip()          # exact match, never case-folded
            password = form.password.data or ""
            match = UID_RE.match(raw)
            user = None
            if match:
                user = User.query.filter(User.uid == raw).first()

            now = datetime.utcnow()
            locked = bool(user and user.locked_until and user.locked_until > now)
            if (
                user
                and match
                and not locked
                and user.is_active
                and user.role == ROLE_BY_LETTER[match.group(1)]
                and user.check_password(password)
            ):
                session.clear()                                    # new session: old CSRF/session data discarded
                login_user(user, remember=False)
                if user.failed_logins or user.locked_until:
                    user.failed_logins = 0
                    user.locked_until = None
                    db.session.commit()
                start_session(user)                                # random server-verified token
                session.permanent = True
                flash(f"Welcome back, {user.greeting_name}.", "ok")
                destination = safe_next(request.args.get("next")) or url_for(
                    {"admin": "admin_home", "teacher": "teacher_home", "student": "student_home"}[user.role]
                )
                return redirect(destination)
            else:
                if user is None or locked:
                    check_password_hash(DUMMY_HASH, password)  # equalise response time
                else:
                    user.failed_logins = (user.failed_logins or 0) + 1
                    if user.failed_logins >= 5:
                        user.locked_until = now + timedelta(minutes=15)
                        user.failed_logins = 0
                    db.session.commit()
                error = "Invalid ID or Password."

    return render_template("login.html", form=form, error=error)


@app.post("/logout")
@login_required
def logout():
    sid = session.get("sid")
    if isinstance(sid, str):
        UserSession.query.filter_by(sid_hash=_hash(sid)).delete(synchronize_session=False)   # token dies server-side
        db.session.commit()
    logout_user()
    session.clear()
    flash("You have been signed out.", "ok")
    return redirect(url_for("login"))


@app.route("/")
@login_required
def index():
    return redirect(
        url_for({"admin": "admin_home", "teacher": "teacher_home", "student": "student_home"}[current_user.role])
    )


# --------------------------------------------------------------------------- shared: notices / settings / photo
@app.get("/notices")
@roles("student", "teacher")
def notices():
    rows = visible_notices().order_by(Announcement.created_at.desc(), Announcement.id.desc()).all()
    read_ids = {
        row.announcement_id
        for row in AnnouncementRead.query.filter_by(user_id=current_user.id).all()
    }
    for announcement in rows:
        if announcement.id not in read_ids:
            db.session.add(
                AnnouncementRead(user_id=current_user.id, announcement_id=announcement.id)
            )
    db.session.commit()
    return render_template("notices.html", rows=rows, seen=read_ids)


class PhotoForm(FlaskForm):
    photo = FileField(
        "Profile picture", validators=[FileRequired(), FileAllowed(["jpg", "jpeg", "png"])]
    )


def save_photo(user, file_storage):
    try:
        Image.open(file_storage.stream).verify()
        file_storage.stream.seek(0)
        image = Image.open(file_storage.stream).convert("RGB")
        image.thumbnail((500, 500))
        filename = uuid.uuid4().hex + ".jpg"
        image.save(os.path.join(app.config["UPLOAD_DIR"], filename), "JPEG", quality=88)
    except Exception:
        return False
    old_photo = user.photo
    user.photo = filename
    db.session.commit()
    if old_photo:
        try:
            os.remove(os.path.join(app.config["UPLOAD_DIR"], old_photo))
        except OSError:
            pass
    return True


@app.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    form = PhotoForm()
    if request.method == "POST":
        action = request.form.get("action", "photo")
        if action == "photo":
            if form.validate_on_submit() and save_photo(current_user, form.photo.data):
                flash("Profile picture updated.", "ok")
            else:
                flash("Please choose a valid JPG or PNG image up to 2 MB.", "error")
        elif action == "name" and current_user.role == "admin":
            new_name = form_text("full_name", 100)
            if new_name:
                current_user.full_name = new_name
                db.session.commit()
                flash("Name updated.", "ok")
            else:
                flash("Name cannot be empty.", "error")
        elif action == "password" and current_user.role == "admin":
            current_pw = request.form.get("current_password", "")
            new_pw = request.form.get("new_password", "")
            confirm_pw = request.form.get("confirm_password", "")
            if not current_user.check_password(current_pw):
                flash("Your current password is incorrect.", "error")
            elif len(new_pw) < 8:
                flash("The new password must be at least 8 characters.", "error")
            elif new_pw != confirm_pw:
                flash("The new passwords do not match.", "error")
            else:
                set_credentials(current_user, new_pw)         # revokes all sessions, including this one
                db.session.commit()
                start_session(current_user)                   # ...then this browser gets a brand-new token
                flash("Admin password updated. Other devices were signed out.", "ok")
        else:
            abort(403)
        return redirect(url_for("settings"))
    return render_template("settings.html", form=form)


@app.get("/photo/<int:uid>")
@login_required
def photo(uid):
    user = db.get_or_404(User, uid)
    allowed = user.id == current_user.id or current_user.role == "admin"
    if not allowed and current_user.role == "teacher" and user.role == "student":
        allowed = user.class_name in teacher_class_names(current_user)
    if not allowed:
        abort(403)
    if not user.photo:
        abort(404)
    return send_from_directory(app.config["UPLOAD_DIR"], user.photo)


# --------------------------------------------------------------------------- student portal
@app.get("/student")
@roles("student")
def student_home():
    today_date = date.today()
    att = month_stats(current_user.id, today_date.year, today_date.month)
    progress = student_progress(current_user.id)
    results = student_result_rows(current_user.id)[:4]
    upcoming = (
        ExamMark.query.join(Exam, Exam.id == ExamMark.exam_id)
        .filter(ExamMark.user_id == current_user.id, ExamMark.marks.is_(None))
        .order_by(Exam.day.asc())
        .limit(3)
        .all()
    )
    diary = (
        diary_visible_query(current_user)
        .order_by(Diary.created_at.desc())
        .limit(3)
        .all()
    )
    notes = visible_notices().order_by(Announcement.created_at.desc()).limit(2).all()
    return render_template(
        "student_home.html",
        att=att,
        progress=progress,
        top=progress[:3],
        results=results,
        upcoming=upcoming,
        diary=diary,
        notes=notes,
        payments=student_payments(current_user.id, 3),
    )


@app.get("/student/attendance")
@roles("student")
def student_attendance():
    today_date = date.today()
    month = parse_month(request.args.get("month"), today_date.strftime("%Y-%m"))
    year, mon = int(month[:4]), int(month[5:7])
    start = date(year, mon, 1)
    end = date(year + (mon == 12), mon % 12 + 1, 1)
    rows = (
        Attendance.query.filter(
            Attendance.user_id == current_user.id, Attendance.day >= start, Attendance.day < end
        )
        .order_by(Attendance.day.desc())
        .all()
    )
    months = [
        datetime.strptime(m, "%Y-%m").date() for m in recent_months(12, since=current_user.created_at)
    ]
    return render_template(
        "student_attendance.html",
        att=month_stats(current_user.id, year, mon),
        rows=rows,
        months=months,
        selected=month,
        label=start.strftime("%B %Y"),
    )


@app.get("/student/results")
@roles("student")
def student_results():
    progress = student_progress(current_user.id)
    rows = student_result_rows(current_user.id)
    best = progress[0] if progress else None
    weakest = progress[-1] if len(progress) > 1 else None
    return render_template(
        "student_results.html", progress=progress, rows=rows, best=best, weakest=weakest
    )


@app.get("/student/tests")
@roles("student")
def student_tests():
    marks = (
        ExamMark.query.join(Exam, Exam.id == ExamMark.exam_id)
        .filter(ExamMark.user_id == current_user.id)
        .order_by(Exam.day.desc(), Exam.id.desc())
        .all()
    )
    upcoming = [m for m in marks if m.marks is None]
    past = [m for m in marks if m.marks is not None]
    return render_template("student_tests.html", upcoming=upcoming, past=past)


def diary_visible_query(user):
    return Diary.query.filter(
        or_(
            (Diary.class_name == user.class_name) & (Diary.class_name.isnot(None)),
            Diary.user_id == user.id,
        )
    )


@app.get("/student/diary")
@roles("student")
def student_diary():
    rows = diary_visible_query(current_user).order_by(Diary.created_at.desc()).limit(100).all()
    return render_template("student_diary.html", rows=rows)


@app.get("/student/fees")
@roles("student")
def student_fees():
    return render_template(
        "student_fees.html",
        payments=student_payments(current_user.id),
        due=current_user.due,
        pending=current_user.pending,
    )


# --------------------------------------------------------------------------- teacher portal
@app.get("/teacher")
@roles("teacher")
def teacher_home():
    classes = teacher_class_names(current_user)
    students = students_for_teacher(current_user)
    today_date = date.today()
    student_ids = [s.id for s in students]
    marked_today = (
        Attendance.query.filter(Attendance.user_id.in_(student_ids), Attendance.day == today_date).count()
        if student_ids
        else 0
    )
    salary_rows = teacher_salary_rows(current_user, 12)
    current_salary = salary_rows[0] if salary_rows else None
    recent_diary = (
        Diary.query.filter_by(author_id=current_user.id).order_by(Diary.created_at.desc()).limit(3).all()
    )
    diary_count = Diary.query.filter_by(author_id=current_user.id).count()
    notes = visible_notices().order_by(Announcement.created_at.desc()).limit(2).all()
    return render_template(
        "teacher_home.html",
        classes=classes,
        student_count=len(students),
        marked_today=marked_today,
        attendance_pct=round(marked_today / len(students) * 100) if students else 0,
        salary=current_salary,
        recent_diary=recent_diary,
        diary_count=diary_count,
        notes=notes,
    )


@app.get("/teacher/classes")
@roles("teacher")
def teacher_classes():
    classes = teacher_class_names(current_user)
    today_date = date.today()
    start = today_date.replace(day=1)
    end = date(today_date.year + (today_date.month == 12), today_date.month % 12 + 1, 1)
    data = []
    for name in classes:
        students = students_in(name)
        stats = attendance_range_stats([s.id for s in students], start, end)
        data.append({"name": name, "count": len(students), "pct": stats["pct"]})
    return render_template("teacher_classes.html", classes=data)


@app.get("/teacher/students")
@roles("teacher")
def teacher_students():
    classes = teacher_class_names(current_user)
    class_name = request.args.get("class_name") or (classes[0] if classes else None)
    if class_name and class_name not in classes:
        abort(403)
    students = students_in(class_name) if class_name else []
    return render_template(
        "teacher_students.html", classes=classes, selected=class_name, students=students
    )


@app.get("/teacher/students/<int:uid>")
@roles("teacher")
def teacher_student(uid):
    student = db.get_or_404(User, uid)
    require_student_access(student)
    att = month_stats(student.id, date.today().year, date.today().month)
    progress = student_progress(student.id)
    marks = student_result_rows(student.id)[:8]
    diary = (
        Diary.query.filter(
            or_(Diary.user_id == student.id, Diary.class_name == student.class_name)
        )
        .order_by(Diary.created_at.desc())
        .limit(5)
        .all()
    )
    return render_template(
        "teacher_student.html", student=student, att=att, progress=progress, marks=marks, diary=diary
    )


@app.route("/teacher/attendance", methods=["GET", "POST"])
@roles("teacher")
def teacher_attendance():
    classes = teacher_class_names(current_user)          # all 15 classes, in order
    if request.method == "POST":
        class_name = request.form.get("class_name", "")
        if class_name not in classes:
            abort(403)
        day = parse_day(request.form.get("day"))
        if not day or day > date.today():
            flash("Choose a valid date (today or earlier).", "error")
            return redirect(url_for("teacher_attendance", class_name=class_name))
        students = [x for x in students_in(class_name) if created_day(x) <= day]
        existing_rows = {
            r.user_id: r for r in Attendance.query.filter(
                Attendance.user_id.in_([s_.id for s_ in students] or [0]), Attendance.day == day)
        }
        edited = 0
        for student in students:
            status = request.form.get(f"status_{student.id}")
            if status not in ("present", "absent"):
                continue
            row = existing_rows.get(student.id) or Attendance(user_id=student.id, day=day)
            if row.status != status or row.marked_by != current_user.id:
                edited += 1
            row.status = status
            row.marked_by = current_user.id
            db.session.add(row)
        db.session.commit()
        flash(f"Attendance saved for {class_name} — {day.strftime('%d %b %Y')} ({edited} updated).", "ok")
        return redirect(url_for("teacher_attendance", class_name=class_name, day=day.isoformat()))

    class_name = request.args.get("class_name", "")
    day = parse_day(request.args.get("day"), date.today())
    if day > date.today():
        day = date.today()
    if class_name not in classes:       # nothing chosen yet: show the dropdown only
        return render_template(
            "teacher_attendance.html", classes=classes, students=[], selected_class=None, day=day,
            existing={}, att=None, marked_count=0, day_present=0, day_absent=0,
        )
    students = [x for x in students_in(class_name) if created_day(x) <= day]
    existing = {
        row.user_id: row.status
        for row in Attendance.query.filter(
            Attendance.user_id.in_([s_.id for s_ in students] or [0]), Attendance.day == day
        ).all()
    }
    att = attendance_range_stats([s_.id for s_ in students], day.replace(day=1), day + timedelta(days=1))
    return render_template(
        "teacher_attendance.html",
        classes=classes,
        students=students,
        selected_class=class_name,
        day=day,
        existing=existing,
        att=att,
        marked_count=len(existing),
        day_present=sum(1 for v in existing.values() if v == "present"),
        day_absent=sum(1 for v in existing.values() if v == "absent"),
    )


@app.get("/teacher/attendance/history")
@roles("teacher")
def teacher_attendance_history():
    classes = teacher_class_names(current_user)
    class_name = request.args.get("class_name") or classes[0]
    if class_name not in classes:
        abort(403)
    month = parse_month(request.args.get("month"), current_month())
    year, mon = int(month[:4]), int(month[5:7])
    start = date(year, mon, 1)
    next_month = date(year + (mon == 12), mon % 12 + 1, 1)
    last_day = (next_month - timedelta(days=1)).day
    days = [date(year, mon, d) for d in range(1, last_day + 1)]
    if (year, mon) == (date.today().year, date.today().month):
        days = [d for d in days if d <= date.today()]
    students = students_in(class_name)
    rows = Attendance.query.filter(
        Attendance.user_id.in_([s.id for s in students]), Attendance.day >= start, Attendance.day < next_month
    ).all()
    records = {(row.user_id, row.day.day): row.status for row in rows}
    summary = {}
    for student in students:
        present = sum(1 for d in days if records.get((student.id, d.day)) == "present")
        total = sum(1 for d in days if (student.id, d.day) in records)
        summary[student.id] = {"present": present, "total": total, "pct": _pct(present, total, school_days(start, next_month))}
    months = [datetime.strptime(m, "%Y-%m").date() for m in recent_months(12, since=min((x.created_at for x in students), default=None))]
    return render_template(
        "teacher_attendance_history.html",
        classes=classes,
        students=students,
        selected_class=class_name,
        month=month,
        month_name=start.strftime("%B %Y"),
        days=days,
        records=records,
        summary=summary,
        months=months,
    )


@app.get("/teacher/exams")
@roles("teacher")
def teacher_exams():
    classes = teacher_class_names(current_user)
    exams = (
        Exam.query.filter(Exam.class_name.in_(classes))
        .order_by(Exam.day.desc(), Exam.id.desc())
        .all()
        if classes
        else []
    )
    rows = []
    for exam in exams:
        student_count = User.query.filter_by(role="student", class_name=exam.class_name).count()
        entered = ExamMark.query.filter(ExamMark.exam_id == exam.id, ExamMark.marks.isnot(None)).count()
        rows.append({"exam": exam, "students": student_count, "entered": entered})
    return render_template("teacher_exams.html", classes=classes, rows=rows)


@app.route("/teacher/exams/new", methods=["GET", "POST"])
@roles("teacher")
def teacher_exam_new():
    classes = teacher_class_names(current_user)
    if not classes:
        flash("Ask the admin to assign you a class first.", "error")
        return redirect(url_for("teacher_classes"))
    if request.method == "POST":
        class_name = request.form.get("class_name", "")
        if class_name not in classes:
            abort(403)
        title = form_text("title", 120)
        subject = form_text("subject", 60)
        day = parse_day(request.form.get("day"), date.today())
        total = form_int("total", 1, 1000)
        if not title or not subject or not day or not total:
            flash("Please complete the test title, subject, date and total marks.", "error")
        else:
            exam = Exam(
                title=title,
                subject=subject,
                class_name=class_name,
                day=day,
                total=total,
                teacher_id=current_user.id,
            )
            db.session.add(exam)
            db.session.commit()
            flash("Test created. Enter the marks below.", "ok")
            return redirect(url_for("teacher_exam", exam_id=exam.id))
    return render_template("teacher_exam_new.html", classes=classes)


@app.route("/teacher/exams/<int:exam_id>", methods=["GET", "POST"])
@roles("teacher")
def teacher_exam(exam_id):
    exam = db.get_or_404(Exam, exam_id)
    require_class_access(exam.class_name)
    students = students_in(exam.class_name)

    if request.method == "POST":
        saved = 0
        for student in students:
            raw = (request.form.get(f"marks_{student.id}") or "").strip()
            remarks = form_text(f"remarks_{student.id}", 255)
            mark = ExamMark.query.filter_by(exam_id=exam.id, user_id=student.id).first()
            if raw == "":
                if mark is not None:
                    mark.marks = None
                    mark.remarks = remarks or None
                    db.session.add(mark)
                continue
            try:
                value = float(raw)
            except ValueError:
                flash(f"Invalid marks for {student.full_name}.", "error")
                db.session.rollback()
                return redirect(url_for("teacher_exam", exam_id=exam.id))
            if value < 0 or value > exam.total:
                flash(f"Marks for {student.full_name} must be between 0 and {exam.total}.", "error")
                return redirect(url_for("teacher_exam", exam_id=exam.id))
            if mark is None:
                mark = ExamMark(exam_id=exam.id, user_id=student.id)
            mark.marks = value
            mark.remarks = remarks or None
            db.session.add(mark)
            saved += 1

        csv_file = request.files.get("marks_file")
        if csv_file and csv_file.filename:
            uploaded, errors = _import_marks_csv(csv_file, exam, students)
            saved += uploaded
            if errors:
                flash("CSV: " + " ".join(errors[:3]), "error")

        db.session.commit()
        flash(f"Marks saved for {exam.class_name} — {exam.title} ({saved} students).", "ok")
        return redirect(url_for("teacher_exam", exam_id=exam.id))

    marks = {m.user_id: m for m in ExamMark.query.filter_by(exam_id=exam.id).all()}
    valid = [m for m in marks.values() if m.marks is not None]
    stats = {
        "entered": len(valid),
        "average": round(sum(m.marks for m in valid) / len(valid), 1) if valid else 0,
        "highest": max((m.marks for m in valid), default=0),
        "lowest": min((m.marks for m in valid), default=0),
    }
    return render_template(
        "teacher_exam.html", exam=exam, students=students, marks=marks, stats=stats
    )


def _import_marks_csv(file_storage, exam, students):
    """Optional CSV upload: columns ``uid,marks,remarks``."""
    errors, saved = [], 0
    allowed = {s.uid.upper(): s for s in students}
    try:
        content = file_storage.stream.read().decode("utf-8-sig")
    except Exception:
        return 0, ["File must be UTF-8 CSV."]
    reader = csv.reader(io.StringIO(content))
    for line_no, row in enumerate(reader, start=1):
        if not row or not "".join(row).strip():
            continue
        if line_no == 1 and row[0].strip().lower() in ("uid", "id", "student_id"):
            continue
        if len(row) < 2:
            errors.append(f"Line {line_no} needs uid,marks.")
            continue
        student = allowed.get(row[0].strip().upper())
        if not student:
            errors.append(f"Line {line_no}: unknown student in this class.")
            continue
        try:
            value = float(row[1].strip())
        except ValueError:
            errors.append(f"Line {line_no}: marks must be a number.")
            continue
        if value < 0 or value > exam.total:
            errors.append(f"Line {line_no}: marks out of range.")
            continue
        mark = ExamMark.query.filter_by(exam_id=exam.id, user_id=student.id).first()
        if mark is None:
            mark = ExamMark(exam_id=exam.id, user_id=student.id)
        mark.marks = value
        mark.remarks = clean_text(row[2], 255) if len(row) > 2 else None
        db.session.add(mark)
        saved += 1
    return saved, errors


@app.post("/teacher/exams/<int:exam_id>/delete")
@roles("teacher")
def teacher_exam_delete(exam_id):
    exam = db.get_or_404(Exam, exam_id)
    require_class_access(exam.class_name)
    if exam.teacher_id != current_user.id:
        abort(403)
    ExamMark.query.filter_by(exam_id=exam.id).delete()
    db.session.delete(exam)
    db.session.commit()
    flash("Test and its marks were deleted.", "ok")
    return redirect(url_for("teacher_exams"))


@app.route("/teacher/diary", methods=["GET", "POST"])
@roles("teacher")
def teacher_diary():
    classes = teacher_class_names(current_user)
    students = students_for_teacher(current_user)
    if request.method == "POST":
        kind = request.form.get("kind", "diary")
        target_type = request.form.get("target_type", "class")
        class_name = request.form.get("class_name", "")
        user_id = form_int("user_id", 1)
        title = form_text("title", 150)
        body = form_text("body", 2000)

        if kind not in ("diary", "homework", "message"):
            abort(400)
        if target_type == "class" and class_name not in classes:
            abort(403)
        if target_type == "student":
            student = db.session.get(User, user_id) if user_id else None
            if not student or student.role != "student" or student.class_name not in classes:
                abort(403)
        if not title or not body:
            flash("A title and message are required.", "error")
        else:
            entry = Diary(
                title=title,
                body=body,
                kind=kind,
                class_name=class_name if target_type == "class" else None,
                user_id=user_id if target_type == "student" else None,
                author_id=current_user.id,
            )
            db.session.add(entry)
            db.session.commit()
            flash("Diary entry sent.", "ok")
            return redirect(url_for("teacher_diary"))

    rows = (
        Diary.query.filter_by(author_id=current_user.id)
        .order_by(Diary.created_at.desc())
        .limit(60)
        .all()
    )
    return render_template("teacher_diary.html", classes=classes, students=students, rows=rows)


@app.post("/teacher/diary/<int:entry_id>/delete")
@roles("teacher")
def teacher_diary_delete(entry_id):
    entry = db.get_or_404(Diary, entry_id)
    if entry.author_id != current_user.id:
        abort(403)
    db.session.delete(entry)
    db.session.commit()
    flash("Diary entry deleted.", "ok")
    return redirect(url_for("teacher_diary"))


@app.get("/teacher/salary")
@roles("teacher")
def teacher_salary():
    rows = teacher_salary_rows(current_user, 12)
    year = date.today().year
    paid_year = sum(
        row["amount"] for row in rows if row["status"] == "paid" and row["month"].startswith(str(year))
    )
    pending = [row for row in rows if row["status"] == "pending"]
    return render_template(
        "teacher_salary.html",
        rows=rows,
        paid_year=paid_year,
        pending_count=len(pending),
        current=rows[0] if rows else None,
    )


# --------------------------------------------------------------------------- admin portal
PER_PAGE = 40


def _page_args(total):
    page = max(request.args.get("page", 1, type=int) or 1, 1)
    pages = max((total + PER_PAGE - 1) // PER_PAGE, 1)
    return min(page, pages), pages


def _pending_sum_query():
    due = User.fee + User.charges
    return func.coalesce(func.sum(case((due > User.paid, due - User.paid), else_=0)), 0)


@app.get("/admin")
@roles("admin")
def admin_home():
    today_date = date.today()
    student_count = User.query.filter_by(role="student").count()
    teacher_count = User.query.filter_by(role="teacher").count()
    present_today, marked_today = 0, 0
    for status, n in (
        db.session.query(Attendance.status, func.count(Attendance.id))
        .join(User, User.id == Attendance.user_id)
        .filter(Attendance.day == today_date, User.role == "student")
        .group_by(Attendance.status)
    ):
        marked_today += n
        present_today += n if status == "present" else 0
    fee_pending = db.session.query(_pending_sum_query()).filter(User.role == "student").scalar() or 0
    salary_pending = 0
    if current_user.is_main_admin:
        paid_ids = db.session.query(Salary.teacher_id).filter(Salary.month == current_month(), Salary.status == "paid")
        salary_pending = (
            db.session.query(func.coalesce(func.sum(User.fee), 0))
            .filter(User.role == "teacher", ~User.id.in_(paid_ids)).scalar() or 0
        )
    recent_students = User.query.filter_by(role="student").order_by(User.created_at.desc()).limit(4).all()
    notices = Announcement.query.order_by(Announcement.created_at.desc()).limit(3).all() if current_user.is_main_admin else []
    return render_template(
        "admin_home.html",
        student_count=student_count,
        teacher_count=teacher_count,
        fee_pending=fee_pending,
        salary_pending=salary_pending,
        present_today=present_today,
        marked_today=marked_today,
        expected_today=student_count,
        recent_students=recent_students,
        notices=notices,
    )


@app.get("/admin/users")
@roles("admin")
def admin_users():
    role = request.args.get("role")
    if not current_user.is_main_admin or role not in ("student", "teacher"):
        role = "student"
    return _admin_role_page(role, "admin_users")


@app.get("/admin/students")
@roles("admin")
def admin_students():
    return _admin_role_page("student", "admin_students")


@app.get("/admin/teachers")
@main_admin_only
def admin_teachers():
    return _admin_role_page("teacher", "admin_teachers")


def _admin_role_page(role, endpoint):
    query = User.query.filter_by(role=role)
    search = (request.args.get("q") or "").strip()[:50]
    if search:
        query = query.filter(or_(User.full_name.ilike(f"%{search}%"), User.uid.ilike(f"%{search}%")))
    total = query.count()
    page, pages = _page_args(total)
    users = (
        query.order_by(User.class_name, User.roll_no, User.full_name)
        .offset((page - 1) * PER_PAGE).limit(PER_PAGE).all()
    )
    creds = {user.id: reveal_password(user) for user in users}      # only the 40 shown
    stats = {
        "total": total,
        "students": User.query.filter_by(role="student").count(),
        "teachers": User.query.filter_by(role="teacher").count(),
        "pending": db.session.query(_pending_sum_query()).filter(User.role == "student").scalar() or 0,
    }
    return render_template(
        "admin_users.html", users=users, creds=creds, role=role, search=search, stats=stats,
        class_map={}, page=page, pages=pages, endpoint=endpoint, total=total,
    )


def _create_user(role, build):
    """Insert one user. The UNIQUE uid constraint guards against two admins saving at the same moment;
    on a clash we simply take the next free ID. Each user gets its own row, hash and password."""
    for _ in range(8):
        user = build(new_uid(role))
        db.session.add(user)
        try:
            db.session.commit()
            return user
        except IntegrityError:
            db.session.rollback()
    raise RuntimeError("Could not allocate a unique ID")


@app.route("/admin/users/new", methods=["GET", "POST"])
@roles("admin")
def admin_user_new():
    role = request.args.get("role", "student")
    if role not in ("student", "teacher") or (role == "teacher" and not current_user.is_main_admin):
        role = "student"
    if request.method == "POST":
        role = request.form.get("role", "student")
        if role not in ("student", "teacher"):
            abort(400)
        if role == "teacher" and not current_user.is_main_admin:
            abort(403)                       # second admins may only add students
        name = form_text("name", 100)
        if not name:
            flash("Full name is required.", "error")
            return render_template("admin_user_new.html", role=role)
        password = gen_password()
        try:
            if role == "student":
                class_name = request.form.get("class_name", "")
                if class_name not in CLASS_OPTIONS:
                    flash("Choose a valid class from Play to Class 12.", "error")
                    return render_template("admin_user_new.html", role=role)
                fee = form_int("fee", 0)
                if fee is None:
                    class_fee = db.session.get(ClassFee, class_name)
                    fee = class_fee.fee if class_fee else 0

                def build(uid):
                    u = User(uid=uid, full_name=name, role="student", class_name=class_name,
                             roll_no=next_roll_no(class_name), fee=fee, active=True)
                    set_credentials(u, password)
                    return u
            else:
                salary = form_int("salary", 1, 10_000_000)
                if salary is None:
                    flash("Enter a valid monthly salary.", "error")
                    return render_template("admin_user_new.html", role=role)

                def build(uid):
                    u = User(uid=uid, full_name=name, role="teacher", fee=salary, active=True)
                    set_credentials(u, password)
                    return u

            user = _create_user(role, build)
        except RuntimeError:
            flash("Could not create the account. Please try again.", "error")
            return render_template("admin_user_new.html", role=role)
        flash(f"{role.capitalize()} created — ID: {user.uid}  ·  Pass: {password}", "ok")
        return redirect(url_for("admin_user", uid=user.id))
    return render_template("admin_user_new.html", role=role)


# ---- Main Admin only: create / manage other admins ---------------------------------------------
@app.route("/admin/admins", methods=["GET", "POST"])
@main_admin_only
def admin_admins():
    if request.method == "POST":
        name = form_text("name", 100)
        if not name:
            flash("Enter the new admin's full name.", "error")
            return redirect(url_for("admin_admins"))
        password = gen_password()

        def build(uid):
            u = User(uid=uid, full_name=name, role="admin", active=True)
            set_credentials(u, password)
            return u

        try:
            user = _create_user("admin", build)
        except RuntimeError:
            flash("Could not create the admin. Please try again.", "error")
            return redirect(url_for("admin_admins"))
        flash(f"Admin created — ID: {user.uid}  ·  Pass: {password}", "ok")
        return redirect(url_for("admin_admins"))
    admins = User.query.filter_by(role="admin").order_by(User.id).all()
    return render_template("admin_admins.html", admins=admins, creds={a.id: reveal_password(a) for a in admins})


@app.post("/admin/admins/<int:uid>/<action>")
@main_admin_only
def admin_admin_action(uid, action):
    target = db.get_or_404(User, uid)
    if target.role != "admin" or target.is_main_admin:
        abort(403)
    if action == "reset":
        password = gen_password()
        set_credentials(target, password)
        target.failed_logins, target.locked_until = 0, None
        db.session.commit()
        flash(f"New password for {target.uid} · Pass: {password}", "ok")
    elif action in ("activate", "deactivate"):
        target.active = action == "activate"
        if not target.active:
            revoke_user_sessions(target.id)
        db.session.commit()
        flash(f"{target.full_name} {'can sign in again' if target.active else 'has been deactivated'}.", "ok")
    elif action == "delete":
        revoke_user_sessions(target.id)
        Attendance.query.filter(Attendance.marked_by == target.id).update({"marked_by": None})
        Payment.query.filter(Payment.created_by == target.id).update({"created_by": None})
        db.session.delete(target)
        db.session.commit()
        flash("Admin account deleted.", "ok")
    else:
        abort(404)
    return redirect(url_for("admin_admins"))


@app.route("/admin/my-website", methods=["GET", "POST"])
@main_admin_only
def admin_website():
    setting = db.session.get(SiteSetting, "website_url")
    if request.method == "POST":
        url = form_text("url", 300)
        parsed = urlparse(url)
        if url and not (parsed.scheme in ("http", "https") and parsed.netloc):
            flash("Enter a full website address starting with https://", "error")
        else:
            if setting is None:
                setting = SiteSetting(key="website_url")
                db.session.add(setting)
            setting.value = url
            db.session.commit()
            flash("Website address saved." if url else "Website address cleared.", "ok")
        return redirect(url_for("admin_website"))
    return render_template("admin_website.html", url=setting.value if setting else "")


# ---- Teacher attendance (Main Admin and Second Admin) ---------------------------------------------
@app.route("/admin/teacher-attendance", methods=["GET", "POST"])
@roles("admin")
def admin_teacher_attendance():
    day = parse_day(request.values.get("day"), date.today())
    if day > date.today():
        day = date.today()
    teachers = [t for t in User.query.filter_by(role="teacher").order_by(User.full_name).all() if created_day(t) <= day]
    ids = [t.id for t in teachers]
    rows = {r.user_id: r for r in Attendance.query.filter(Attendance.user_id.in_(ids), Attendance.day == day)} if ids else {}
    if request.method == "POST":
        for teacher in teachers:
            status = "absent" if request.form.get(f"status_{teacher.id}") == "absent" else "present"
            row = rows.get(teacher.id) or Attendance(user_id=teacher.id, day=day)
            row.status, row.marked_by = status, current_user.id
            db.session.add(row)
        db.session.commit()
        flash(f"Teacher attendance saved for {day.strftime('%d %b %Y')}.", "ok")
        return redirect(url_for("admin_teacher_attendance", day=day.isoformat()))
    start = day.replace(day=1)
    month_counts = {}
    if ids:
        for uid_, status, n in (
            db.session.query(Attendance.user_id, Attendance.status, func.count(Attendance.id))
            .filter(Attendance.user_id.in_(ids), Attendance.day >= start, Attendance.day <= day)
            .group_by(Attendance.user_id, Attendance.status)
        ):
            month_counts.setdefault(uid_, {})[status] = n
    expected = school_days(start, day + timedelta(days=1))
    summary = {}
    for teacher in teachers:
        c = month_counts.get(teacher.id, {})
        summary[teacher.id] = {"present": c.get("present", 0), "absent": c.get("absent", 0),
                               "pct": _pct(c.get("present", 0), c.get("present", 0) + c.get("absent", 0), expected)}
    return render_template("admin_teacher_attendance.html", teachers=teachers, day=day, existing={k: v.status for k, v in rows.items()},
                           summary=summary, expected=expected, month_name=start.strftime("%B %Y"))


# ---- Student lookup: attendance across months/years + fees (no graphs) ---------------------------------
@app.get("/admin/lookup")
@roles("admin")
def admin_lookup():
    q = (request.args.get("q") or "").strip()[:50]
    results = []
    if q:
        results = (
            User.query.filter(User.role == "student",
                              or_(User.full_name.ilike(f"%{q}%"), User.uid.ilike(f"%{q}%")))
            .order_by(User.full_name).limit(30).all()
        )
    return render_template("admin_lookup.html", q=q, results=results)


@app.get("/admin/lookup/<int:uid>")
@roles("admin")
def admin_lookup_student(uid):
    student = db.get_or_404(User, uid)
    if student.role != "student":
        abort(404)
    today_date = date.today()
    since = created_day(student)                      # history starts when the student was added
    years = list(range(since.year, today_date.year + 1))
    year = request.args.get("year", type=int)
    year = year if year in years else today_date.year
    by_day = {
        r.day: r.status for r in Attendance.query.filter(
            Attendance.user_id == student.id, Attendance.day >= date(year, 1, 1), Attendance.day < date(year + 1, 1, 1))
    }
    months = []
    for m in range(1, 13):
        start = date(year, m, 1)
        end = date(year + (m == 12), m % 12 + 1, 1)
        if start > today_date or end <= since:
            continue
        cursor, last, days, present, absent = max(start, since), min(end - timedelta(days=1), today_date), [], 0, 0
        while cursor <= last:
            status = by_day.get(cursor)
            present += status == "present"
            absent += status == "absent"
            days.append({"weekday": cursor.strftime("%A"), "label": cursor.strftime("%d %b %Y"),
                         "status": status or ("off" if cursor.weekday() in WEEKLY_OFF else "none")})
            cursor += timedelta(days=1)
        expected = school_days(start, end)
        months.append({"key": start.strftime("%Y-%m"), "label": start.strftime("%B %Y"), "present": present,
                       "absent": absent, "expected": expected, "pct": _pct(present, present + absent, expected), "days": days})
    months.reverse()                                   # newest month first
    return render_template("admin_lookup_student.html", s=student, years=years, year=year, months=months,
                           payments=student_payments(student.id))


@app.get("/admin/users/<int:uid>")
@roles("admin")
def admin_user(uid):
    if not current_user.is_main_admin:           # second admins get the read-only record view
        return redirect(url_for("admin_lookup_student", uid=uid))
    user = db.get_or_404(User, uid)
    if user.role == "admin" or (user.role != "student" and not current_user.is_main_admin):
        abort(403)
    today_date = date.today()
    data = {
        "u": user,
        "password": reveal_password(user),
        "today": today_date,
        "att": month_stats(user.id, today_date.year, today_date.month),
        "recent_attendance": Attendance.query.filter_by(user_id=user.id)
        .order_by(Attendance.day.desc())
        .limit(8)
        .all(),
        "payments": student_payments(user.id, 8),
        "progress": student_progress(user.id) if user.role == "student" else [],
        "marks": student_result_rows(user.id)[:6] if user.role == "student" else [],
        "classes": [],
        "salary_rows": teacher_salary_rows(user, 6) if user.role == "teacher" else [],
        "salary_current": None,
    }
    if user.role == "teacher":
        data["salary_current"] = next((row for row in data["salary_rows"] if row["month"] == current_month()), None)
    return render_template("admin_user.html", **data)


@app.post("/admin/users/<int:uid>/<action>")
@main_admin_only
def admin_action(uid, action):
    user = db.get_or_404(User, uid)
    if user.role == "admin":
        abort(403)
    destination = request.form.get("next")
    redirect_to = {
        "fees": url_for("admin_fees"),
        "salaries": url_for("admin_salaries"),
        "students": url_for("admin_students"),
        "teachers": url_for("admin_teachers"),
        "users": url_for("admin_users"),
    }.get(destination, url_for("admin_user", uid=user.id))

    if action == "pay":
        amount = form_int("amount", 1)
        if amount is None:
            flash("Enter a valid payment amount.", "error")
        else:
            applied = record_payment(user, amount, form_text("note", 150))
            if applied:
                db.session.commit()
                flash(f"Payment of {money(applied)} recorded for {user.full_name}.", "ok")
            else:
                flash("There is nothing pending on this account.", "error")
    elif action == "paid":
        applied = record_payment(user, user.pending, "Marked fully paid")
        if applied:
            db.session.commit()
            flash(f"{user.full_name} marked fully paid ({money(applied)}).", "ok")
        else:
            flash("This account is already fully paid.", "error")
    elif action == "charge":
        amount = form_int("amount", 1)
        if amount is None:
            flash("Enter a valid charge amount.", "error")
        else:
            user.charges = (user.charges or 0) + amount
            db.session.commit()
            flash(f"Charge of {money(amount)} added for {user.full_name}.", "ok")
    elif action == "reset":
        password = gen_password()
        set_credentials(user, password)
        user.failed_logins = 0
        user.locked_until = None
        db.session.commit()
        flash(f"New password for {user.uid}: Pass: {password}", "ok")
    elif action == "update":
        name = form_text("full_name", 100)
        if not name:
            flash("Name cannot be empty.", "error")
        else:
            user.full_name = name
            if user.role == "student":
                class_name = request.form.get("class_name", "")
                if class_name not in CLASS_OPTIONS:
                    flash("Choose a valid class.", "error")
                else:
                    user.class_name = class_name
                    fee = form_int("fee", 0)
                    if fee is not None:
                        user.fee = fee
            elif user.role == "teacher":
                salary = form_int("salary", 1, 10_000_000)
                if salary is not None:
                    user.fee = salary
            db.session.commit()
            flash("Profile updated.", "ok")
    elif action == "attendance":
        day = parse_day(request.form.get("day"))
        status = request.form.get("status")
        if user.role != "student" or not day or day > date.today() or day < created_day(user) or status not in ("present", "absent"):
            flash("Choose a valid date and status.", "error")
        else:
            row = Attendance.query.filter_by(user_id=user.id, day=day).first()
            if row is None:
                row = Attendance(user_id=user.id, day=day)
            row.status = status
            row.marked_by = current_user.id
            db.session.add(row)
            db.session.commit()
            flash(f"Attendance for {day.strftime('%d %b %Y')} set to {status}.", "ok")
    elif action == "activate":
        user.active = True
        db.session.commit()
        flash(f"{user.full_name} can sign in again.", "ok")
    elif action == "deactivate":
        revoke_user_sessions(user.id)
        user.active = False
        db.session.commit()
        flash(f"{user.full_name} has been deactivated.", "ok")
    elif action == "salary":
        if user.role != "teacher":
            abort(400)
        month = parse_month(request.form.get("month"), current_month())
        if month > current_month() or month < user.created_at.strftime("%Y-%m"):
            flash("Salary records only exist from the month the teacher was added up to the current month.", "error")
            return redirect(url_for("admin_user", uid=user.id))
        amount = form_int("amount", 0) or user.fee
        record = Salary.query.filter_by(teacher_id=user.id, month=month).first()
        if record is None:
            record = Salary(teacher_id=user.id, month=month, amount=amount)
        record.amount = amount
        record.status = "paid" if request.form.get("status") == "paid" else "pending"
        record.paid_on = date.today() if record.status == "paid" else None
        db.session.add(record)
        db.session.commit()
        flash(f"Salary for {month_label(month)} marked {record.status}.", "ok")
        redirect_to = url_for("admin_salaries", month=month)
    elif action == "delete":
        _delete_user(user)
        db.session.commit()
        flash("Account and all its records were deleted.", "ok")
        return redirect(url_for("admin_users"))
    else:
        abort(404)
    return redirect(redirect_to)


def _delete_user(user):
    revoke_user_sessions(user.id)
    Attendance.query.filter_by(user_id=user.id).delete()
    Attendance.query.filter(Attendance.marked_by == user.id).update({"marked_by": None})
    Payment.query.filter(Payment.created_by == user.id).update({"created_by": None})
    ExamMark.query.filter_by(user_id=user.id).delete()
    Diary.query.filter(or_(Diary.user_id == user.id, Diary.author_id == user.id)).delete()
    Payment.query.filter_by(user_id=user.id).delete()
    Salary.query.filter_by(teacher_id=user.id).delete()
    TeacherClass.query.filter_by(teacher_id=user.id).delete()
    AnnouncementRead.query.filter_by(user_id=user.id).delete()
    Announcement.query.filter(
        Announcement.audience == "user", Announcement.target == user.uid
    ).delete()
    for exam in Exam.query.filter_by(teacher_id=user.id).all():
        ExamMark.query.filter_by(exam_id=exam.id).delete()
        db.session.delete(exam)
    if user.photo:
        try:
            os.remove(os.path.join(app.config["UPLOAD_DIR"], user.photo))
        except OSError:
            pass
    db.session.delete(user)


@app.get("/admin/fees")
@roles("admin")
def admin_fees():
    query = User.query.filter_by(role="student")
    search = (request.args.get("q") or "").strip()[:50]
    class_name = request.args.get("class_name", "")
    if search:
        query = query.filter(or_(User.full_name.ilike(f"%{search}%"), User.uid.ilike(f"%{search}%")))
    if class_name in CLASS_OPTIONS:
        query = query.filter(User.class_name == class_name)
    total = query.count()
    page, pages = _page_args(total)
    students = query.order_by(User.class_name, User.roll_no, User.full_name).offset((page - 1) * PER_PAGE).limit(PER_PAGE).all()
    sums = query.with_entities(
        func.coalesce(func.sum(User.fee), 0), func.coalesce(func.sum(User.charges), 0),
        func.coalesce(func.sum(User.paid), 0), _pending_sum_query(),
        func.coalesce(func.sum(case((User.fee + User.charges <= User.paid, 1), else_=0)), 0),
    ).order_by(None).one()
    return render_template(
        "admin_fees.html", students=students, total_fee=sums[0], total_charges=sums[1], total_paid=sums[2],
        total_pending=sums[3], paid_count=sums[4], page=page, pages=pages, total=total, search=search,
        class_name=class_name,
    )


@app.get("/admin/salaries")
@main_admin_only
def admin_salaries():
    month = parse_month(request.args.get("month"), current_month())
    first_teacher = db.session.query(func.min(User.created_at)).filter(User.role == "teacher").scalar()
    if month > current_month() or (first_teacher and month < first_teacher.strftime("%Y-%m")):
        month = current_month()
    teachers = [t for t in User.query.filter_by(role="teacher").order_by(User.full_name).all()
                if t.created_at.strftime("%Y-%m") <= month]
    records = {
        row.teacher_id: row
        for row in Salary.query.filter_by(month=month).all()
    }
    rows = []
    for teacher in teachers:
        record = records.get(teacher.id)
        rows.append(
            {
                "teacher": teacher,
                "amount": record.amount if record else teacher.fee,
                "status": record.status if record else "pending",
                "paid_on": record.paid_on if record else None,
            }
        )
    months = [datetime.strptime(m, "%Y-%m").date() for m in recent_months(8, since=first_teacher)]
    return render_template(
        "admin_salaries.html",
        rows=rows,
        month=month,
        month_name=month_label(month),
        months=months,
        paid_count=sum(1 for r in rows if r["status"] == "paid"),
        total=sum(r["amount"] for r in rows),
        paid_total=sum(r["amount"] for r in rows if r["status"] == "paid"),
    )


@app.route("/admin/class-fees", methods=["GET", "POST"])
@main_admin_only
def admin_class_fees():
    if request.method == "POST":
        mode = request.form.get("mode")
        if mode == "class":
            class_name = request.form.get("class_name", "")
            fee = form_int("fee", 0)
            if class_name not in CLASS_OPTIONS or fee is None:
                flash("Choose a class and a valid fee.", "error")
            else:
                db.session.merge(ClassFee(class_name=class_name, fee=fee))
                for student in User.query.filter_by(role="student", class_name=class_name):
                    student.fee = fee
                db.session.commit()
                flash(f"Class {class_name} fee set to {money(fee)}.", "ok")
        elif mode == "global":
            percent = form_int("percent", 1, 100)
            if percent is None:
                flash("Enter an increase between 1 and 100 percent.", "error")
            else:
                for student in User.query.filter_by(role="student"):
                    student.fee = round(student.fee * (1 + percent / 100))
                for class_fee in ClassFee.query:
                    class_fee.fee = round(class_fee.fee * (1 + percent / 100))
                db.session.commit()
                flash(f"All student fees increased by {percent}%.", "ok")
        else:
            abort(400)
        return redirect(url_for("admin_class_fees"))

    fees = {row.class_name: row.fee for row in ClassFee.query}
    rows = []
    for name in CLASS_OPTIONS:
        rows.append(
            {
                "class_name": name,
                "fee": fees.get(name),
                "students": User.query.filter_by(role="student", class_name=name).count(),
            }
        )
    return render_template("admin_class_fees.html", rows=rows)


@app.route("/admin/announcements", methods=["GET", "POST"])
@main_admin_only
def admin_notices():
    if request.method == "POST":
        audience = request.form.get("audience", "")
        target = form_text("target", 30)
        title = form_text("title", 150)
        body = form_text("body", 2000)
        valid = audience in ("all", "teachers")
        if audience == "class":
            valid = target in CLASS_OPTIONS
        if audience == "user":
            valid = bool(User.query.filter(User.uid == target.upper(), User.role != "admin").first())
            target = target.upper()
        if not valid or not title or not body:
            flash("Check the audience, title and message.", "error")
        else:
            db.session.add(
                Announcement(
                    title=title,
                    body=body,
                    audience=audience,
                    target=target if audience in ("class", "user") else None,
                    priority="high" if request.form.get("high") else "normal",
                )
            )
            db.session.commit()
            flash("Announcement sent.", "ok")
        return redirect(url_for("admin_notices"))

    rows = Announcement.query.order_by(Announcement.created_at.desc()).limit(40).all()
    recipients = User.query.filter(User.role != "admin").order_by(User.full_name).all()
    return render_template(
        "admin_notices.html", rows=rows, recipients=recipients
    )


@app.post("/admin/announcements/<int:notice_id>/delete")
@main_admin_only
def admin_notice_delete(notice_id):
    notice = db.get_or_404(Announcement, notice_id)
    AnnouncementRead.query.filter_by(announcement_id=notice.id).delete()
    db.session.delete(notice)
    db.session.commit()
    flash("Announcement deleted.", "ok")
    return redirect(url_for("admin_notices"))


# --------------------------------------------------------------------------- errors
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(429)
@app.errorhandler(500)
def handle_error(error):
    code = getattr(error, "code", 500)
    messages = {
        400: "That request could not be processed. Please try again.",
        403: "You do not have access to this page.",
        404: "Page not found.",
        413: "That file is too large (2 MB maximum).",
        429: "Too many requests. Please slow down and try again shortly.",
        500: "Something went wrong. Please try again.",
    }
    if code == 500:
        db.session.rollback()
        app.logger.exception("Unhandled error")
    return render_template("error.html", code=code, message=messages.get(code, "Something went wrong.")), code


@app.errorhandler(CSRFError)
def csrf_error(error):
    return (
        render_template(
            "error.html",
            code=400,
            message="Your session expired or the form was invalid. Please go back and try again.",
        ),
        400,
    )


@app.after_request
def security_headers(response):
    response.headers.update(
        {
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "same-origin",
            "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
            "Cross-Origin-Opener-Policy": "same-origin",
            "Content-Security-Policy": (
                "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; "
                "form-action 'self'; base-uri 'self'; script-src 'self'; "
                "style-src 'self' 'unsafe-inline'; font-src 'self'; object-src 'none'"
            ),
        }
    )
    if PROD:
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    if current_user.is_authenticated:
        response.headers["Cache-Control"] = "no-store, max-age=0"
    return response


# --------------------------------------------------------------------------- bootstrap & demo data
FIXED_ADMIN_ID = "SKI-A-0001"
FIXED_ADMIN_PASSWORD = "678oiuu"


def ensure_admin():
    """The ONLY account that exists on a fresh database: the initial Admin."""
    if User.query.filter_by(uid=FIXED_ADMIN_ID).first():
        return None
    admin = User(uid=FIXED_ADMIN_ID, full_name="School Administrator", role="admin", active=True)
    set_credentials(admin, FIXED_ADMIN_PASSWORD)
    db.session.add(admin)
    db.session.commit()
    click.echo("=" * 62)
    click.echo("  SKI initial admin created (database is otherwise EMPTY)")
    click.echo(f"  ID       : {FIXED_ADMIN_ID}")
    click.echo(f"  Password : {FIXED_ADMIN_PASSWORD}")
    click.echo("=" * 62)
    return admin


def _make_user(uid, name, role, **kwargs):
    password = kwargs.pop("password", None)
    user = User(uid=uid, full_name=name, role=role, **kwargs)
    set_credentials(user, password or gen_password())
    db.session.add(user)
    return user


def retire_old_demo_database():
    """Older builds seeded fake students/teachers. If such a database exists, move it
    aside (never deleted) so this launch starts 100% blank."""
    marker = os.path.join(INSTANCE, ".demo_seeded")
    db_file = os.path.join(INSTANCE, "ski.db")
    if os.path.exists(marker):
        if os.path.exists(db_file):
            backup = os.path.join(INSTANCE, "ski.demo-backup-" + datetime.utcnow().strftime("%Y%m%d%H%M%S") + ".db")
            os.replace(db_file, backup)
            click.echo(f"  Old demo database moved to {os.path.basename(backup)}; starting blank.")
        os.remove(marker)


def purge_legacy_data():
    """Delete records dated BEFORE the account they belong to existed (impossible in real use, so they are
    legacy/dummy leftovers: old fake attendance, old pending salary months, old payments). History therefore
    always starts at the moment a student/teacher is added. One day of margin protects timezone edges."""
    margin = timedelta(days=1)
    created = {uid: c for uid, c in db.session.query(User.id, User.created_at)}
    removed = 0
    for uid, first in db.session.query(Attendance.user_id, func.min(Attendance.day)).group_by(Attendance.user_id).all():
        c = created.get(uid)
        if c and first < c.date() - margin:
            removed += Attendance.query.filter(Attendance.user_id == uid, Attendance.day < c.date() - margin).delete(synchronize_session=False)
    for row_id, month, uid in db.session.query(Salary.id, Salary.month, Salary.teacher_id).all():
        c = created.get(uid)
        if c and month < (c - margin).strftime("%Y-%m"):
            removed += Salary.query.filter_by(id=row_id).delete(synchronize_session=False)
    for row_id, paid_on, uid in db.session.query(Payment.id, Payment.paid_on, Payment.user_id).all():
        c = created.get(uid)
        if c and paid_on and paid_on < c.date() - margin:
            removed += Payment.query.filter_by(id=row_id).delete(synchronize_session=False)
    if removed:
        db.session.commit()
        click.echo(f"  Removed {removed} legacy record(s) dated before their account existed.")


def fresh_start():
    """`python app.py --fresh`: move the whole database aside (kept as a backup) and begin 100% blank."""
    stamp = datetime.utcnow().strftime("%Y%m%d%H%M%S")
    for suffix in ("", "-wal", "-shm"):
        path = os.path.join(INSTANCE, "ski.db" + suffix)
        if os.path.exists(path):
            os.replace(path, os.path.join(INSTANCE, f"ski.backup-{stamp}.db{suffix}"))
    click.echo(f"  Previous database saved as instance/ski.backup-{stamp}.db - starting completely blank.")


def bootstrap():
    db.create_all()
    ensure_admin()
    purge_legacy_data()


@app.cli.command("init-db")
def init_db_command():
    """Create tables and the first admin account."""
    bootstrap()
    click.echo("Database ready.")


@app.cli.command("create-admin")
@click.argument("name")
@click.option("--uid", default=None, help="Admin ID (default: next SKI-A-####)")
@click.option("--password", default=None, help="Password (default: generated)")
def create_admin_command(name, uid, password):
    """Create an additional administrator."""
    db.create_all()
    admin_uid = (uid or new_uid("admin")).upper()
    if not UID_RE.match(admin_uid) or UID_RE.match(admin_uid).group(1) != "A":
        raise click.ClickException("Admin ID must look like SKI-A-1001.")
    if User.query.filter(func.upper(User.uid) == admin_uid).first():
        raise click.ClickException("That ID already exists.")
    password = password or gen_password()
    admin = User(uid=admin_uid, full_name=clean_text(name, 100), role="admin", active=True)
    set_credentials(admin, password)
    db.session.add(admin)
    db.session.commit()
    click.echo(f"Admin ID: {admin_uid}\nPassword: {password}")


@app.cli.command("reset-password")
@click.argument("uid")
def reset_password_command(uid):
    """Reset a password and print the new one (recovery use)."""
    db.create_all()
    user = User.query.filter(func.upper(User.uid) == uid.upper()).first()
    if not user:
        raise click.ClickException("No account with that ID.")
    password = gen_password()
    set_credentials(user, password)
    user.failed_logins = 0
    user.locked_until = None
    db.session.commit()
    click.echo(f"{user.uid} new password: {password}  (all their sessions were signed out)")


if __name__ == "__main__":
    if "--fresh" in sys.argv:
        fresh_start()
    retire_old_demo_database()
    with app.app_context():
        bootstrap()
    host, port = os.environ.get("HOST", "127.0.0.1"), int(os.environ.get("PORT", "5000"))
    try:
        from waitress import serve          # production-grade server: handles 100+ simultaneous users
    except ImportError:                      # pragma: no cover
        app.run(host=host, port=port, threaded=True, debug=False)
    else:
        click.echo(f"  SKI portal running at http://{host}:{port}/login   (Ctrl+C to stop)")
        serve(app, host=host, port=port, threads=int(os.environ.get("THREADS", "24")),
              connection_limit=1000, channel_timeout=60)
