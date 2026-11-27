"""Security + workflow verification.   Run from the project folder:   python tests/test_security.py

Uses a throw-away database, so your real data is never touched. Every check prints PASS/FAIL.
"""
import os
import re
import sys
import tempfile
import unittest
from datetime import date

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
_tmp = tempfile.mkdtemp()
os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(_tmp, "test.db")
os.environ["SECRET_KEY"] = "automated-test-secret-key-0123456789abcdef"
os.environ.pop("SKI_ENV", None)

import app as A  # noqa: E402

CRED = re.compile(r"ID:\s*(SKI-[AST]-\d+).{0,14}?Pass:\s*([A-Za-z0-9]+)", re.S)
TOKEN = re.compile(r'<input[^>]*csrf_token[^>]*>')
VALUE = re.compile(r'value="([^"]+)"')
UA = "TestBrowser/1.0"


def token_from(html):
    tag = TOKEN.search(html)
    found = VALUE.search(tag.group(0)) if tag else None
    return found.group(1) if found else ""


class Browser:
    """One browser = one cookie jar + one User-Agent."""

    def __init__(self, ua=UA):
        self.client, self.ua = A.app.test_client(), ua

    def get(self, path, **kw):
        return self.client.get(path, headers={"User-Agent": self.ua}, **kw)

    def csrf(self):
        page = self.get("/login") if not self._authed() else self.get("/profile")
        return token_from(page.get_data(as_text=True))

    def _authed(self):
        return self.get("/profile").status_code == 200

    def post(self, path, data=None, **kw):
        data = dict(data or {})
        data.setdefault("csrf_token", self.csrf())
        return self.client.post(path, data=data, headers={"User-Agent": self.ua}, **kw)

    def login(self, uid, password):
        page = self.get("/login").get_data(as_text=True)
        return self.client.post("/login", data={"uid": uid, "password": password, "csrf_token": token_from(page)},
                                headers={"User-Agent": self.ua})


def session_cookie(response):
    for header in response.headers.getlist("Set-Cookie"):
        m = re.match(r"(ski_session)=([^;]+)", header)
        if m:
            return m.group(2)
    return None


def replay(cookie, path, ua=UA):
    """Use a stolen cookie from a *different* client (no shared cookie jar)."""
    return A.app.test_client(use_cookies=False).get(path, headers={"Cookie": f"ski_session={cookie}", "User-Agent": ua})


def is_login_redirect(resp):
    return resp.status_code in (301, 302, 303, 307) and "/login" in resp.headers.get("Location", "")


def concrete(rule):
    return re.sub(r"<(?:\w+:)?\w+>", "1", rule.rule)


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with A.app.app_context():
            A.bootstrap()
        cls.main = Browser()
        assert cls.main.login("SKI-A-0001", "678oiuu").status_code == 302, "initial admin cannot sign in"

        r = cls.main.post("/admin/admins", {"name": "Second Admin"}, follow_redirects=True)
        cls.second_uid, cls.second_pw = CRED.search(r.get_data(as_text=True)).groups()
        r = cls.main.post("/admin/users/new", {"role": "teacher", "name": "Test Teacher", "salary": "30000"}, follow_redirects=True)
        cls.teacher_uid, cls.teacher_pw = CRED.search(r.get_data(as_text=True)).groups()
        cls.student_uid, cls.student_pw, cls.student_id = cls.make_student(cls.main, "Test Student")

        cls.second, cls.teacher, cls.student = Browser(), Browser(), Browser()
        assert cls.second.login(cls.second_uid, cls.second_pw).status_code == 302
        assert cls.teacher.login(cls.teacher_uid, cls.teacher_pw).status_code == 302
        assert cls.student.login(cls.student_uid, cls.student_pw).status_code == 302

    @staticmethod
    def make_student(browser, name):
        r = browser.post("/admin/users/new", {"role": "student", "name": name, "class_name": "Class 5", "fee": "1500"},
                         follow_redirects=True)
        uid, pw = CRED.search(r.get_data(as_text=True)).groups()
        with A.app.app_context():
            sid = A.User.query.filter_by(uid=uid).first().id
        return uid, pw, sid

    # ---- 1. direct-URL protection ------------------------------------------------------------
    def test_01_logged_out_visitor_gets_nothing(self):
        guest = Browser()
        checked = 0
        for rule in A.app.url_map.iter_rules():
            if rule.endpoint in A.PUBLIC_ENDPOINTS:
                continue
            path = concrete(rule)
            if "GET" in rule.methods:
                r = guest.get(path)
                self.assertTrue(is_login_redirect(r) or r.status_code == 401, f"GET {path} -> {r.status_code}")
                self.assertNotIn("School Administrator", r.get_data(as_text=True))
            if "POST" in rule.methods:
                r = guest.client.post(path, data={}, headers={"User-Agent": UA})
                self.assertTrue(is_login_redirect(r) or r.status_code == 401, f"POST {path} -> {r.status_code}")
            checked += 1
        self.assertGreater(checked, 40)

    def test_02_unknown_urls_do_not_leak_for_guests(self):
        for path in ("/admin/anything", "/api/students", "/admin/../admin", "/uploads/x.jpg"):
            r = Browser().get(path)
            self.assertTrue(is_login_redirect(r) or r.status_code in (401, 404), f"{path} -> {r.status_code}")

    def test_03_every_view_declares_authorization(self):
        open_ok = {"index", "logout", "settings", "photo"}       # any signed-in user
        for rule in A.app.url_map.iter_rules():
            if rule.endpoint in A.PUBLIC_ENDPOINTS:
                continue
            view = A.app.view_functions[rule.endpoint]
            if rule.endpoint not in open_ok:
                self.assertTrue(getattr(view, "allowed_roles", None), f"{rule.endpoint} has no role rule")

    # ---- 1b. role separation ---------------------------------------------------------------
    def test_04_teacher_and_student_cannot_reach_other_portals(self):
        for browser, banned in ((self.teacher, ("/admin", "/student")), (self.student, ("/admin", "/teacher"))):
            for rule in A.app.url_map.iter_rules():
                path = concrete(rule)
                if not any(path == p or path.startswith(p + "/") for p in banned):
                    continue
                if "GET" in rule.methods:
                    self.assertEqual(browser.get(path).status_code, 403, f"GET {path}")
                if "POST" in rule.methods:
                    self.assertEqual(browser.post(path).status_code, 403, f"POST {path}")

    def test_05_second_admin_cannot_use_main_admin_pages(self):
        for rule in A.app.url_map.iter_rules():
            view = A.app.view_functions[rule.endpoint]
            if not getattr(view, "main_only", False):
                continue
            path = concrete(rule)
            if "GET" in rule.methods:
                self.assertEqual(self.second.get(path).status_code, 403, f"GET {path}")
            if "POST" in rule.methods:
                self.assertEqual(self.second.post(path, {"name": "x"}).status_code, 403, f"POST {path}")

    def test_06_main_admin_exclusive_features(self):
        for path in ("/admin/admins", "/admin/my-website"):
            self.assertEqual(self.main.get(path).status_code, 200)
            self.assertEqual(self.second.get(path).status_code, 403)
        self.assertIn("My Website", self.main.get("/admin").get_data(as_text=True))
        self.assertNotIn("My Website", self.second.get("/admin").get_data(as_text=True))
        self.assertNotIn("/admin/my-website", self.second.get("/admin/students").get_data(as_text=True))

    # ---- 4. second admin permissions -------------------------------------------------------
    def test_07_second_admin_can_add_students_and_use_allowed_pages(self):
        for path in ("/admin", "/admin/students", "/admin/users/new", "/admin/lookup", "/admin/teacher-attendance", "/admin/fees"):
            self.assertEqual(self.second.get(path).status_code, 200, path)
        uid, pw, _ = self.make_student(self.second, "Added By Second Admin")
        self.assertIn(uid, self.second.get("/admin/students").get_data(as_text=True))
        r = self.second.post("/admin/users/new", {"role": "teacher", "name": "Nope", "salary": "1000"})
        self.assertEqual(r.status_code, 403)                      # but never teachers / admins
        self.assertEqual(self.second.post("/admin/admins", {"name": "Nope"}).status_code, 403)

    # ---- 2. sessions & cookies ---------------------------------------------------------------
    def test_08_cookie_attributes(self):
        r = Browser().login("SKI-A-0001", "678oiuu")
        cookie = [h for h in r.headers.getlist("Set-Cookie") if h.startswith("ski_session=")][0]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Lax", cookie)
        self.assertEqual(A.app.config["SESSION_COOKIE_SECURE"], A.PROD)      # Secure whenever SKI_ENV=production

    def test_09_stolen_cookie_is_useless_in_another_browser_and_after_logout(self):
        b = Browser()
        cookie = session_cookie(b.login(self.student_uid, self.student_pw))
        self.assertEqual(replay(cookie, "/student").status_code, 200)             # same browser identity works
        self.assertTrue(is_login_redirect(replay(cookie, "/student", ua="EvilDevice/9")))   # different device: refused
        b2 = Browser()
        cookie2 = session_cookie(b2.login(self.student_uid, self.student_pw))
        self.assertEqual(b2.post("/logout").status_code, 302)
        self.assertTrue(is_login_redirect(replay(cookie2, "/student")))          # replay after logout: refused

    def test_10_tampered_or_forged_cookie_rejected(self):
        cookie = session_cookie(Browser().login(self.student_uid, self.student_pw))
        flipped = cookie[:-3] + ("AAA" if not cookie.endswith("AAA") else "BBB")
        self.assertTrue(is_login_redirect(replay(flipped, "/student")))
        self.assertTrue(is_login_redirect(replay("totally-made-up", "/student")))

    def test_11_password_reset_and_deactivation_end_sessions(self):
        uid, pw, sid = self.make_student(self.main, "Revoke Me")
        b = Browser()
        self.assertEqual(b.login(uid, pw).status_code, 302)
        self.assertEqual(b.get("/student").status_code, 200)
        self.assertEqual(self.main.post(f"/admin/users/{sid}/reset").status_code, 302)
        self.assertTrue(is_login_redirect(b.get("/student")))                    # old session dead after reset
        self.assertNotIn("Welcome", b.login(uid, pw).get_data(as_text=True))     # old password dead too
        uid2, pw2, sid2 = self.make_student(self.main, "Deactivate Me")
        c = Browser()
        c.login(uid2, pw2)
        self.assertEqual(c.get("/student").status_code, 200)
        self.main.post(f"/admin/users/{sid2}/deactivate")
        self.assertTrue(is_login_redirect(c.get("/student")))
        self.assertEqual(Browser().login(uid2, pw2).status_code, 200)            # login page again, not a redirect

    # ---- 3. authentication ----------------------------------------------------------------------
    def test_12_invalid_logins_and_lockout(self):
        for uid, pw in (("SKI-S-0000", "x"), ("SKI-A-0001", "wrong"), ("ski-a-0001", "678oiuu"), ("admin", "678oiuu"), ("", "")):
            r = Browser().login(uid, pw)
            self.assertEqual(r.status_code, 200, uid)
            self.assertIn("Invalid ID or Password", r.get_data(as_text=True))
        uid, pw, _ = self.make_student(self.main, "Lock Me")
        for _ in range(5):
            Browser().login(uid, "bad-password")
        self.assertIn("Invalid ID or Password", Browser().login(uid, pw).get_data(as_text=True))   # locked even with the right password

    def test_13_passwords_are_hashed(self):
        with A.app.app_context():
            user = A.User.query.filter_by(uid=self.student_uid).first()
            self.assertNotEqual(user.password_hash, self.student_pw)
            self.assertTrue(user.password_hash.startswith(("scrypt:", "pbkdf2:")))

    def test_14_csrf_enforced_for_signed_in_users(self):
        r = self.main.client.post("/admin/lookup", data={}, headers={"User-Agent": UA})
        self.assertIn(r.status_code, (400, 405))
        r = self.second.client.post("/admin/users/new", data={"role": "student", "name": "x", "class_name": "Play"},
                                    headers={"User-Agent": UA})
        self.assertEqual(r.status_code, 400)                                     # no CSRF token => refused

    def test_15_login_page_has_no_id_hint(self):
        html = Browser().get("/login").get_data(as_text=True)
        for hint in ("SKI-S-", "SKI-T-", "SKI-A-", "starts with", "prefix"):
            self.assertNotIn(hint, html)
        self.assertIn("contact the", html.lower())

    # ---- 5/6/7. attendance + clean slate ------------------------------------------------------------
    def test_16_attendance_flow_percentage_and_drilldown(self):
        today = date.today()
        r = self.teacher.post("/teacher/attendance", {"class_name": "Class 5", "day": today.isoformat(),
                                                      f"status_{self.student_id}": "present"})
        self.assertEqual(r.status_code, 302)
        with A.app.app_context():
            stats = A.month_stats(self.student_id)
            self.assertEqual(stats["present"], 1)
            if stats["expected"] > 1:
                self.assertLess(stats["pct"], 100)                                # one mark is NOT 100%
        html = self.second.get(f"/admin/lookup/{self.student_id}").get_data(as_text=True)
        self.assertIn("<details", html)
        self.assertIn("data-close-details", html)
        self.assertIn(today.strftime("%A"), html)                                 # weekday name
        self.assertIn(today.strftime("%d %b %Y"), html)                           # date
        self.assertIn("Present", html)

    def test_17_clean_slate(self):
        with A.app.app_context():
            self.assertEqual(A.Payment.query.count(), 0)
            teacher = A.User.query.filter_by(uid=self.teacher_uid).first()
            self.assertEqual(len(A.teacher_salary_rows(teacher)), 1)               # only the current month
            student = A.db.session.get(A.User, self.student_id)
            self.assertEqual(student.pending, student.due)                         # pending starts at the full fee
            A.db.session.add(A.Attendance(user_id=student.id, day=date(2026, 7, 10), status="absent"))
            A.db.session.commit()
            A.purge_legacy_data()                                                  # July 2026 record pre-dates the account
            self.assertEqual(A.Attendance.query.filter_by(user_id=student.id, day=date(2026, 7, 10)).count(), 0)
        html = self.main.get(f"/admin/lookup/{self.student_id}").get_data(as_text=True)
        self.assertEqual(len(re.findall(r'id="m-\d{4}-\d{2}"', html)), 1)          # only the month the student was added


if __name__ == "__main__":
    unittest.main(verbosity=2)
