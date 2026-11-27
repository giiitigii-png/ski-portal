# SKI School Management Ecosystem

One local Flask application that tightly links the **Admin**, **Teacher** and **Student**
portals around a single SQLite database. The UI is mobile-first (white, dark-grey and the
school's orange/gold) with a hamburger drawer on both Admin and Teacher portals.

Everything runs offline — no CDN, no external fonts, no build step.

---

## 1. Quick start (Windows / PowerShell)

```powershell
cd "C:\Users\dell\Documents\Default Project\ski_portal"

# 1) Create and activate a virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2) Install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt

# 3) Run the app (creates an EMPTY database on first launch)
python app.py
```

Open **http://127.0.0.1:5000/login**  (always through Flask - never open the .html files directly).

> If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass`
> or call the interpreter directly: `.\.venv\Scripts\python.exe app.py`. `start.bat` does it all.

### The only account that exists on first launch

| Role  | ID          | Password  |
|-------|-------------|-----------|
| Admin | `SKI-A-0001`| `678oiuu` |

There is **no demo data**: no students, teachers, attendance, marks, fees, notices or salaries.
Everything appears only after the Admin (or a Teacher) enters it. Change the admin password
from **Settings** once you are done testing.

If an older build created demo data, the first launch of this version moves that database to
`instance/ski.demo-backup-<time>.db` (nothing is deleted) and starts blank.

---

## Security model (what protects every page)

* **Default-deny guard** (`guard_request` in `app.py`) runs before every request, ahead of CSRF: no valid server-side
  session = login redirect (browsers) or 401 (API-style/POST calls) with no data. Unknown URLs behave the same for guests.
* **Roles are enforced on the server**, three independent ways: the `@roles(...)` / `@main_admin_only` decorator on
  each view, the same rule re-checked centrally by the guard, and a URL-prefix lock (`/admin` = admins only,
  `/teacher` = teachers, `/student` = students). Hiding a button is never the only protection.
* **Server-side sessions**: the cookie holds only a random 384-bit token; the database stores its SHA-256 hash with
  the user, role, browser fingerprint (User-Agent) and last-seen time. Every request re-checks: token exists,
  belongs to this user, idle < 30 min (`SESSION_IDLE_MINUTES`), age < 8 h (`SESSION_MAX_HOURS`), account still active,
  role unchanged, same browser. A cookie copied to another browser/device is refused and destroyed.
* **Revocation**: logout, password change/reset, deactivation, deletion all delete the server-side sessions at once
  (changing the admin password signs out every other device).
* **Cookies**: `HttpOnly`, `SameSite=Lax`, `Secure` + `__Host-` prefix when `SKI_ENV=production` (serve over HTTPS).
* **Passwords**: salted scrypt hashes (never plain text). Admin's viewable copy is Fernet-encrypted.
* **Brute force**: per-account lockout (5 wrong passwords = 15 min), per-IP limits, identical "Invalid ID or Password."
  message for every failure. **CSRF** token on every form (8 h expiry). Security headers + strict CSP.
* No dev/preview bypass exists in the code. If `SKI_ENV=production` and `SECRET_KEY` is missing the app refuses to start.

### Run the automated checks
```
python tests/test_security.py
```
It uses a temporary database and checks: logged-out access to every URL, teacher/student/second-admin URL
manipulation, Main-Admin-only pages, cookie flags, stolen-cookie / other-device / after-logout replay, tampered
cookies, reset/deactivate revocation, login lockout, CSRF, second admin adding students, the attendance drill-down
and the clean-slate rules.

## Clean slate

* New database = only the Admin account. Nothing is pre-filled.
* Records can never pre-date the account they belong to: attendance sheets only list students/teachers that existed
  on that date, and salary history starts in the month a teacher was added. On every start the app deletes any
  leftover record dated before its owner existed (old fake attendance, old pending salary months, old payments).
* Want a completely empty system? Stop the app and run `python app.py --fresh` (or double-click `start_fresh.bat`).
  The old database is kept as `instance/ski.backup-<time>.db`, never deleted.

## Admin roles

| | Main Admin (`SKI-A-0001`) | Second Admin (created by the Main Admin) |
|---|---|---|
| Create / reset / delete other admins (**Admins** page) | Yes | No (page hidden, 403 if typed in) |
| **My Website** button/page | Yes | No (hidden, 403) |
| Add students (also via the menu: **Add student**), search students, view student attendance (all months/years, day-by-day) | Yes | Yes |
| View student fees | Yes (and record payments) | Yes (read-only) |
| Mark **teacher attendance** | Yes | Yes |
| Teachers, salaries, class fees, announcements, passwords, delete | Yes | No |

Role checks are made on the server for every request, not only by hiding buttons.
To change what a second admin may do, edit `MAIN_ONLY` and the `@main_admin_only` decorators in `app.py`.

## Attendance maths

Percentage = **present days / school days elapsed in that calendar month** (Mon-Sat; Sunday is off - change
`WEEKLY_OFF` in `app.py`). Marking 1 day present on the 1st school day gives 100% of 1 day; marking it on the
10th school day gives 10%. On the 1st of a new month the denominator restarts, so every graph shows 0% until new
attendance is saved. History for past months and years is never deleted.

## Running for 100+ users / 1000+ students

`python app.py` uses the **waitress** server (24 threads), SQLite in WAL mode (many readers + one writer without
blocking) and a connection pool. IDs go beyond 4 digits automatically (SKI-S-10000 ...), and each student is its
own database row with its own hashed password, fee record and attendance rows (unique per student per day).
Lists are paged (40 per page). For a large school on a busy day use PostgreSQL: set `DATABASE_URL` and run several
workers; see below.

## 2. Test the complete workflow

1. **Admin** - sign in with `SKI-A-0001` / `678oiuu`. Dashboard shows zeros.
   - **Class fees** (optional): set the monthly fee for a class.
   - **Students -> Add student**: name + class (Play to Class 12). ID (`SKI-S-####`) and
     password are generated and saved immediately. Tap any person in the list to see
     `ID: ... | Pass: ...`.
   - **Teachers -> Add teacher** (Main Admin): name and salary (`SKI-T-####`). Teachers are not tied to a class.
2. **Teacher** - sign out, sign in with the ID/password you just generated.
   - **Attendance**: open the **class dropdown** (Play, Nursery, Prep, Class 1 ... Class 12), pick a class and its
     saved students appear. Tap **P/A** per student (tap again to flip), save. History is stored permanently.
   - **Tests & marks**: create a test, enter marks. **Diary & messages**: send to a class or student.
3. **Student** - sign out, sign in with a student's generated ID/password. The dashboard
   starts at zero and fills as the Teacher/Admin enters attendance, marks, diary and fees.

Typing any ID or password that is not in the database (or a lowercase / wrong-prefix ID such as
`ski-s-9001` or `SKI-X-1`) returns **"Invalid ID or Password."** There is no self-registration,
guest mode or frontend-only login. A wrong prefix for the account's role is rejected too.

---

## 3. Project structure

```
ski_portal/
├── app.py                     # routes, RBAC, auth, admin/teacher/student logic
├── models.py                  # SQLAlchemy ORM models (no raw SQL)
├── requirements.txt
├── .env.example
├── start.bat                  # one-click local launcher (Windows)
├── static/
│   ├── css/app.css            # mobile-first theme, drawer, P/A toggle, charts
│   ├── js/app.js              # drawer, P/A flip, copy credentials, confirms
│   └── img/logo.png
├── templates/
│   ├── base.html              # phone shell: top bar + hamburger drawer
│   ├── login.html             # single strict login door
│   ├── _macros.html           # icons, avatars, donut, bars, CSRF helper
│   ├── admin_*.html           # dashboard, people, fees, payroll, notices, profile
│   ├── teacher_*.html         # dashboard, classes, attendance, exams, diary, salary
│   ├── student_*.html         # dashboard, attendance, results, tests, diary, fees
│   ├── notices.html           # shared announcements for teachers/students
│   ├── settings.html          # profile photo / admin-only name & password
│   └── error.html             # 400/403/404/413/429/500 pages
├── instance/ski.db            # created automatically (SQLite)
├── instance/secret_key        # dev secret (generated once)
└── uploads/                   # re-encoded profile pictures
```

---

## 4. Data model (SQLAlchemy)

| Model | Purpose |
|---|---|
| `User` | Admin / teacher / student account, role, class, fee or salary, hash + encrypted credential copy |
| `ClassFee` | Monthly fee per class (Play → Class 12) |
| `TeacherClass` | Classes a teacher is authorised to access |
| `Attendance` | One row per student per day (`present` / `absent`), unique constraint |
| `Exam` | Test/exam created for a class with total marks |
| `ExamMark` | Subject-wise marks per student, feeds progress charts |
| `Diary` | Teacher diary / homework / personal message (class or student) |
| `Announcement` | Admin notice (all / class / teachers / user) |
| `AnnouncementRead` | Read receipts for the unread badge |
| `Salary` | Teacher monthly salary status (paid / pending) |
| `Payment` | Fee payment history used by the admin and student ledgers |

---

## 5. Security implementation

* **Strict database authentication** — ID is parsed as `SKI-[AST]-####`, looked up in the
  database (exact, case-sensitive match), checked for the correct role, active flag and
  Werkzeug password hash. No hardcoded/frontend credentials.
* **Admin-only account creation** — there is no registration route. Student IDs use `S`,
  teacher IDs `T`, admin IDs `A`; IDs are unique and generated sequentially.
* **Password hashing** — `werkzeug.security` (scrypt) with a per-password salt.
* **Admin credential viewer** — the exact password is also stored as a Fernet-encrypted
  value (key derived from `SECRET_KEY`) so the Admin can reveal it. It is decrypted only in
  admin-only routes and never exposed to student/teacher routes. Changing `SECRET_KEY`
  invalidates the encrypted copy; reset the password in that case.
* **RBAC** — `@roles(...)` on every portal route, ownership checks on every teacher/student
  object (teachers cannot open another class; students only see their own data).
* **CSRF** — Flask-WTF `CSRFProtect` on all POST forms.
* **Rate limiting + lockout** — login allows 120 attempts/minute per IP (a whole school can share one router) while each ACCOUNT locks silently for 15 minutes after 5 wrong passwords;
  five failures lock the account for 15 minutes.
* **Session security** — HttpOnly, SameSite=Lax cookies, `Secure` in production, 45-minute
  idle lifetime, strong session protection, cache disabled for signed-in pages.
* **SQL injection** — 100% SQLAlchemy ORM/parameterised queries.
* **XSS** — Jinja auto-escaping everywhere plus a sanitiser (`clean_text`) for diary,
  announcements and free-text fields. A strict CSP allows only same-origin scripts/styles
  (inline styles are allowed for chart bars).
* **Uploads** — images verified with Pillow and re-encoded to JPEG, random filenames,
  2 MB limit, served only to authorised users.
* **Headers** — CSP, `X-Frame-Options: DENY`, `nosniff`, referrer policy, permissions policy,
  HSTS in production.

### Production notes

```powershell
$env:SKI_ENV="production"
$env:SECRET_KEY="<64-char random hex>"
$env:DATABASE_URL="sqlite:///C:/data/ski.db"   # or PostgreSQL
$env:RATELIMIT_STORAGE_URI="redis://localhost:6379/0"
python app.py
```

Run behind HTTPS (reverse proxy) and change the initial admin password immediately. For a
multi-worker deployment use PostgreSQL + Redis; the built-in rate limiter uses Redis when
`RATELIMIT_STORAGE_URI` is set.

Do not use `flask run --debug` in production.

---

## 6. Useful commands

```powershell
# Create tables + the initial admin (SKI-A-0001)
flask --app app init-db

# Add another admin (prints credentials)
flask --app app create-admin "Deputy Head" --uid SKI-A-1002

# Emergency password reset (prints the new password)
flask --app app reset-password SKI-S-9001   # use an ID that exists
```

All pages are real Flask routes, so open the app through `http://127.0.0.1:5000` — do not
open the HTML files directly with `file://` (that would break links and forms).
