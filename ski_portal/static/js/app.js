/* SKI portal — small, dependency-free progressive enhancement. */
(function () {
  "use strict";

  var body = document.body;
  var drawer = document.getElementById("drawer");
  var scrim = document.getElementById("scrim");
  var menuBtn = document.getElementById("menuBtn");
  var closeBtn = document.getElementById("closeDrawer");

  function openDrawer() {
    if (!drawer) return;
    body.classList.add("drawer-open");
    if (menuBtn) menuBtn.setAttribute("aria-expanded", "true");
    var first = drawer.querySelector("a, button");
    if (first) first.focus({ preventScroll: true });
  }

  function closeDrawer() {
    if (!drawer) return;
    body.classList.remove("drawer-open");
    if (menuBtn) {
      menuBtn.setAttribute("aria-expanded", "false");
      menuBtn.focus({ preventScroll: true });
    }
  }

  if (menuBtn) {
    menuBtn.addEventListener("click", function () {
      if (body.classList.contains("drawer-open")) closeDrawer();
      else openDrawer();
    });
  }
  if (scrim) scrim.addEventListener("click", closeDrawer);
  if (closeBtn) closeBtn.addEventListener("click", closeDrawer);
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape" && body.classList.contains("drawer-open")) closeDrawer();
  });
  if (drawer) {
    drawer.querySelectorAll("a").forEach(function (link) {
      link.addEventListener("click", function () {
        if (window.innerWidth < 900) closeDrawer();
      });
    });
  }

  /* P/A toggle: every click flips the value before the form is saved. */
  document.querySelectorAll(".att-toggle").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = button.querySelector('input[type="hidden"]');
      if (!input) return;
      var next = input.value === "present" ? "absent" : "present";
      input.value = next;
      button.dataset.status = next;
      button.setAttribute("aria-pressed", next === "present" ? "true" : "false");
      button.setAttribute(
        "aria-label",
        (next === "present" ? "Present" : "Absent") + " — tap to change"
      );
      updateAttendanceCount(button);
    });
  });

  function updateAttendanceCount(button) {
    var scope = button.closest(".card") || document;
    var buttons = scope.querySelectorAll(".att-toggle");
    var present = 0;
    buttons.forEach(function (item) {
      if (item.dataset.status === "present") present += 1;
    });
    var presentEl = scope.querySelector("[data-present-count]");
    var absentEl = scope.querySelector("[data-absent-count]");
    if (presentEl) presentEl.textContent = String(present);
    if (absentEl) absentEl.textContent = String(buttons.length - present);
  }

  /* Copy-to-clipboard for generated credentials. */
  document.querySelectorAll("[data-copy]").forEach(function (button) {
    button.addEventListener("click", function () {
      var target = button.getAttribute("data-copy");
      var el = document.getElementById(target);
      var text = el ? el.textContent.trim() : "";
      if (!text || text === "—") return;
      var done = function () {
        var old = button.textContent;
        button.textContent = "Copied";
        setTimeout(function () {
          button.textContent = old;
        }, 1400);
      };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(done);
      } else {
        var area = document.createElement("textarea");
        area.value = text;
        area.setAttribute("readonly", "");
        area.style.position = "fixed";
        area.style.opacity = "0";
        document.body.appendChild(area);
        area.select();
        try {
          document.execCommand("copy");
        } catch (err) {
          /* ignore */
        }
        document.body.removeChild(area);
        done();
      }
    });
  });

  /* Show / hide password inputs. */
  document.querySelectorAll("[data-pw-toggle]").forEach(function (button) {
    button.addEventListener("click", function () {
      var input = document.getElementById(button.getAttribute("data-pw-toggle"));
      if (!input) return;
      var show = input.type === "password";
      input.type = show ? "text" : "password";
      button.textContent = show ? "Hide" : "Show";
      button.setAttribute("aria-label", show ? "Hide password" : "Show password");
    });
  });

  /* Confirmation for destructive forms. */
  document.querySelectorAll("form[data-confirm]").forEach(function (form) {
    form.addEventListener("submit", function (event) {
      if (!window.confirm(form.getAttribute("data-confirm"))) {
        event.preventDefault();
      }
    });
  });

  /* Prevent accidental double submits. */
  document.querySelectorAll("form[data-once]").forEach(function (form) {
    form.addEventListener("submit", function () {
      var button = form.querySelector('button[type="submit"], button:not([type])');
      if (button) {
        button.disabled = true;
        button.textContent = "Saving…";
      }
    });
  });

  /* Flash messages fade out (errors stay a little longer). */
  document.querySelectorAll(".flash").forEach(function (flash) {
    var delay = flash.classList.contains("error") ? 9000 : 6000;
    setTimeout(function () {
      flash.classList.add("fade");
      setTimeout(function () {
        flash.remove();
      }, 450);
    }, delay);
  });

  /* Diary target selector: class list vs individual student. */
  var targetSelect = document.getElementById("target_type");
  if (targetSelect) {
    var classBox = document.getElementById("target_class_box");
    var studentBox = document.getElementById("target_student_box");
    var syncTarget = function () {
      var isStudent = targetSelect.value === "student";
      if (classBox) classBox.hidden = isStudent;
      if (studentBox) studentBox.hidden = !isStudent;
    };
    targetSelect.addEventListener("change", syncTarget);
    syncTarget();
  }

  /* Auto-uppercase IDs and strip spaces while typing. */
  document.querySelectorAll("input[data-uid]").forEach(function (input) {
    input.addEventListener("blur", function () {
      input.value = input.value.trim().toUpperCase().replace(/\s+/g, "");
    });
  });

  /* Keep role-specific fields visible on the add-user screen. */
  var roleSelect = document.getElementById("new_role");
  if (roleSelect) {
    var studentFields = document.getElementById("student_fields");
    var teacherFields = document.getElementById("teacher_fields");
    var syncRole = function () {
      var teacher = roleSelect.value === "teacher";
      if (studentFields) studentFields.hidden = teacher;
      if (teacherFields) teacherFields.hidden = !teacher;
    };
    roleSelect.addEventListener("change", syncRole);
    syncRole();
  }
})();

/* Auto-submit a GET filter form when a dropdown/date changes (class picker, date picker). */
document.querySelectorAll("[data-autosubmit]").forEach(function (el) {
  el.addEventListener("change", function () {
    if (el.form) el.form.submit();
  });
});

/* "Close" button inside an expanded month (admin attendance drill-down). */
document.querySelectorAll("[data-close-details]").forEach(function (button) {
  button.addEventListener("click", function () {
    var box = button.closest("details");
    if (!box) return;
    box.open = false;
    var head = box.querySelector("summary");
    if (head && head.scrollIntoView) head.scrollIntoView({ block: "nearest" });
  });
});
