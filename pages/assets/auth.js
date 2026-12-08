/*
 * beck-auth pages: one small script for every page.
 * By David Beck (built-by-Beck). No frameworks, no build step.
 * All user data is written with textContent (never innerHTML), so it can't inject HTML.
 */
(() => {
  "use strict";

  const page = document.body.dataset.page;
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));
  const msgBox = $("[data-msg]");
  let csrfToken = null;
  let config = { appName: "", afterLoginPath: "/", emailEnabled: false, minPasswordLength: 10 };

  // --------------------------------------------------------------- helpers

  function say(text, kind = "info") {
    if (!msgBox) return;
    msgBox.hidden = !text;
    msgBox.textContent = text || "";
    msgBox.className = `auth-msg auth-msg-${kind}`;
    msgBox.setAttribute("role", kind === "error" ? "alert" : "status");
    if (text) msgBox.scrollIntoView({ block: "nearest", behavior: "smooth" });
  }

  async function api(path, { method = "GET", body } = {}) {
    const headers = { Accept: "application/json" };
    if (method !== "GET") {
      if (!csrfToken) csrfToken = (await api("csrf")).csrfToken;
      headers["Content-Type"] = "application/json";
      headers["X-CSRF-Token"] = csrfToken;
    }
    const res = await fetch(`api/${path}`, {
      method,
      headers,
      credentials: "same-origin",
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = {};
    try {
      data = await res.json();
    } catch {
      /* empty body */
    }
    if (!res.ok) {
      const err = new Error(data.error?.message || "Something went wrong. Please try again.");
      err.code = data.error?.code;
      throw err;
    }
    return data;
  }

  /** Only allow redirects to pages on this same site (stops open-redirect tricks). */
  function safeNext() {
    const next = new URLSearchParams(location.search).get("next");
    if (next && next.startsWith("/") && !next.startsWith("//") && !next.includes("\\")) return next;
    return config.afterLoginPath || "/";
  }

  function keepNext() {
    const next = new URLSearchParams(location.search).get("next");
    if (!next) return;
    for (const a of $$("[data-keep-next]")) a.href += `?next=${encodeURIComponent(next)}`;
  }

  /** Read a token from the #fragment, then remove it from the address bar. */
  function takeToken() {
    const token = new URLSearchParams(location.hash.slice(1)).get("token");
    if (token) history.replaceState(null, "", location.pathname + location.search);
    return token;
  }

  function formValues(form) {
    const out = {};
    for (const el of form.elements) {
      if (!el.name) continue;
      out[el.name] = el.type === "checkbox" ? el.checked : el.value;
    }
    return out;
  }

  /** Wire a form: disables the button while working, shows errors. */
  function onSubmit(name, handler) {
    const form = $(`[data-form="${name}"]`);
    if (!form) return;
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = $("button[type=submit]", form);
      if (button) button.disabled = true;
      say("");
      try {
        await handler(formValues(form), form);
      } catch (err) {
        say(err.message, "error");
        if (err.code === "CSRF_FAILED") csrfToken = null;
      } finally {
        if (button) button.disabled = false;
      }
    });
  }

  const fmtDate = (ms) => new Date(ms).toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });

  function describeDevice(ua) {
    if (!ua) return "Unknown device";
    const browser = /Edg\//.test(ua) ? "Edge" : /Chrome\//.test(ua) ? "Chrome" : /Firefox\//.test(ua) ? "Firefox"
      : /Safari\//.test(ua) ? "Safari" : "Browser";
    const os = /Windows/.test(ua) ? "Windows" : /Android/.test(ua) ? "Android" : /iPhone|iPad/.test(ua) ? "iOS"
      : /Mac OS X/.test(ua) ? "macOS" : /Linux/.test(ua) ? "Linux" : "";
    return os ? `${browser} on ${os}` : browser;
  }

  // ----------------------------------------------------------------- pages

  const pages = {
    login() {
      keepNext();
      let lastEmail = "";
      const resend = $("[data-resend]");
      onSubmit("login", async (v) => {
        lastEmail = v.email;
        resend.hidden = true;
        try {
          const r = await api("login", { method: "POST", body: { email: v.email, password: v.password, remember: v.remember } });
          if (r.status === "two_factor_required") {
            const next = new URLSearchParams(location.search).get("next");
            location.href = `2fa${next ? `?next=${encodeURIComponent(next)}` : ""}`;
            return;
          }
          location.href = safeNext();
        } catch (err) {
          if (err.code === "EMAIL_NOT_VERIFIED") resend.hidden = false;
          throw err;
        }
      });
      resend.addEventListener("click", async () => {
        try {
          await api("verify-email/resend", { method: "POST", body: { email: lastEmail } });
          say("If that account needs confirming, we've sent a new link. Check your inbox.", "success");
          resend.hidden = true;
        } catch (err) {
          say(err.message, "error");
        }
      });
    },

    signup() {
      keepNext();
      const hint = $("[data-pw-hint]");
      if (hint) hint.textContent = `At least ${config.minPasswordLength} characters. A short phrase you don't use anywhere else works well.`;
      onSubmit("signup", async (v, form) => {
        if (v.password !== v.confirm) throw new Error("The passwords don't match.");
        const r = await api("signup", { method: "POST", body: { email: v.email, password: v.password } });
        if (r.status === "signed_in") {
          location.href = safeNext();
          return;
        }
        form.hidden = true;
        say("Almost done! Check your email for a link to confirm your address, then sign in.", "success");
      });
    },

    forgot() {
      onSubmit("forgot", async (v, form) => {
        await api("password/forgot", { method: "POST", body: { email: v.email } });
        form.hidden = true;
        say("If an account exists for that email, a reset link is on its way. It expires in 1 hour.", "success");
      });
    },

    reset() {
      const token = takeToken();
      if (!token) {
        $("[data-form=reset]").hidden = true;
        say("This reset link is incomplete. Please use the link from your email, or request a new one.", "error");
        return;
      }
      onSubmit("reset", async (v, form) => {
        if (v.password !== v.confirm) throw new Error("The passwords don't match.");
        await api("password/reset", { method: "POST", body: { token, password: v.password } });
        form.hidden = true;
        say("Your password has been changed. You can sign in now.", "success");
      });
    },

    async verify() {
      const token = takeToken();
      const h1 = $("h1");
      try {
        if (!token) throw new Error("This link is incomplete. Please use the link from your email.");
        await api("verify-email", { method: "POST", body: { token } });
        h1.textContent = "Email confirmed";
        say("Thanks! Your email address is confirmed. You can sign in now.", "success");
      } catch (err) {
        h1.textContent = "Couldn't confirm your email";
        say(`${err.message} You can request a new link by trying to sign in.`, "error");
      }
    },

    async "confirm-email"() {
      const token = takeToken();
      const h1 = $("h1");
      try {
        if (!token) throw new Error("This link is incomplete. Please use the link from your email.");
        const r = await api("email/confirm", { method: "POST", body: { token } });
        h1.textContent = "Email changed";
        say(`Your account email is now ${r.user.email}.`, "success");
      } catch (err) {
        h1.textContent = "Couldn't change your email";
        say(err.message, "error");
      }
    },

    "2fa"() {
      $("#code")?.focus();
      onSubmit("2fa", async (v) => {
        await api("login/2fa", { method: "POST", body: { code: v.code } });
        location.href = safeNext();
      });
    },

    async account() {
      let me;
      try {
        me = (await api("me")).user;
      } catch (err) {
        say(err.message, "error");
        return;
      }
      if (!me) {
        location.href = `login?next=${encodeURIComponent(location.pathname)}`;
        return;
      }
      const render = (user) => {
        me = user;
        $('[data-field="email"]').textContent = user.email;
        $('[data-field="verified"]').textContent = user.emailVerified ? "Email confirmed" : "Email not confirmed yet";
        $('[data-field="role"]').textContent = user.role;
        $('[data-field="created"]').textContent = fmtDate(user.createdAt);
        $$('[data-field-value="email"]').forEach((el) => (el.value = user.email));
        $$("[data-2fa-on]").forEach((el) => (el.hidden = !user.twoFactorEnabled));
        $$("[data-2fa-off]").forEach((el) => (el.hidden = user.twoFactorEnabled));
      };
      render(me);
      if (!config.emailEnabled) $$("[data-needs-email]").forEach((el) => (el.hidden = true));

      const showCodes = (codes) => {
        const list = $("[data-backup-list]");
        list.replaceChildren(...codes.map((c) => Object.assign(document.createElement("li"), { textContent: c })));
        $("[data-backup-codes]").hidden = false;
      };

      async function loadSessions() {
        const { sessions } = await api("sessions");
        const list = $("[data-sessions]");
        list.replaceChildren(...sessions.map((s) => {
          const li = document.createElement("li");
          const info = document.createElement("span");
          info.textContent = `${describeDevice(s.userAgent)}${s.current ? " (this device)" : ""} · last active ${fmtDate(s.lastSeenAt)}${s.ip ? ` · ${s.ip}` : ""}`;
          li.append(info);
          if (!s.current) {
            const btn = Object.assign(document.createElement("button"), { type: "button", className: "auth-link", textContent: "Sign out" });
            btn.addEventListener("click", async () => {
              await api(`sessions/${encodeURIComponent(s.id)}`, { method: "DELETE" }).catch((e) => say(e.message, "error"));
              loadSessions();
            });
            li.append(btn);
          }
          return li;
        }));
      }
      loadSessions().catch((e) => say(e.message, "error"));

      const actions = {
        async logout() {
          await api("logout", { method: "POST" });
          location.href = "login";
        },
        async "logout-others"() {
          const r = await api("logout-all", { method: "POST", body: {} });
          say(`Signed out ${r.signedOut} other device(s).`, "success");
          loadSessions();
        },
        async export() {
          const data = await api("account/export");
          const url = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
          const a = Object.assign(document.createElement("a"), { href: url, download: "my-account-data.json" });
          document.body.append(a);
          a.click();
          a.remove();
          URL.revokeObjectURL(url);
        },
        async "2fa-setup"(button) {
          const r = await api("2fa/setup", { method: "POST" });
          $("[data-qr]").src = r.qrCodeDataUrl;
          $("[data-secret]").textContent = r.secret.match(/.{1,4}/g).join(" ");
          $("[data-2fa-setup]").hidden = false;
          button.hidden = true;
          $("#enable-code").focus();
        },
      };
      $$("[data-action]").forEach((btn) =>
        btn.addEventListener("click", async () => {
          btn.disabled = true;
          try {
            await actions[btn.dataset.action](btn);
          } catch (err) {
            say(err.message, "error");
          } finally {
            btn.disabled = false;
          }
        }));

      onSubmit("change-password", async (v, form) => {
        await api("password/change", { method: "POST", body: { currentPassword: v.currentPassword, newPassword: v.newPassword } });
        form.reset();
        say("Password changed. Your other devices were signed out.", "success");
        loadSessions();
      });

      onSubmit("change-email", async (v, form) => {
        await api("email/change", { method: "POST", body: { newEmail: v.newEmail, password: v.password } });
        form.reset();
        say("Check your new inbox for a confirmation link. Your email won't change until you click it.", "success");
      });

      onSubmit("2fa-enable", async (v) => {
        const r = await api("2fa/enable", { method: "POST", body: { code: v.code } });
        render({ ...me, twoFactorEnabled: true });
        showCodes(r.backupCodes);
        say("Two-factor sign-in is on. Save your backup codes!", "success");
      });

      onSubmit("2fa-codes", async (v, form) => {
        const r = await api("2fa/backup-codes", { method: "POST", body: v });
        form.reset();
        showCodes(r.backupCodes);
        say("New backup codes made. Your old ones no longer work.", "success");
      });

      onSubmit("2fa-disable", async (v, form) => {
        await api("2fa/disable", { method: "POST", body: v });
        form.reset();
        $("[data-backup-codes]").hidden = true;
        $("[data-2fa-setup]").hidden = true;
        $('[data-action="2fa-setup"]').hidden = false;
        render({ ...me, twoFactorEnabled: false });
        say("Two-factor sign-in is off.", "success");
      });

      onSubmit("delete", async (v) => {
        if (!v.confirm) throw new Error("Please tick the box to confirm.");
        await api("account/delete", { method: "POST", body: { password: v.password, code: v.code || undefined } });
        document.querySelector("main").replaceChildren(
          Object.assign(document.createElement("h1"), { textContent: "Account deleted" }),
          Object.assign(document.createElement("p"), { textContent: "Your account and its data have been permanently deleted." }),
        );
      });
    },
  };

  // ------------------------------------------------------------------ start

  (async () => {
    try {
      config = await api("config");
      $$("[data-app-name]").forEach((el) => (el.textContent = config.appName));
      if (config.appName) document.title = `${document.title} – ${config.appName}`;
    } catch {
      /* pages still work with defaults */
    }
    if (!config.emailEnabled) {
      for (const a of $$('a[href="forgot"]')) a.closest("p").hidden = true;
    }
    await pages[page]?.();
  })();
})();
