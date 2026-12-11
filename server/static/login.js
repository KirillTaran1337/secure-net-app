"use strict";
const form = document.getElementById("login");
const otpBlock = document.getElementById("otp-block");
const out = document.getElementById("out");
const MESSAGES = {
  invalid_credentials: "Невірний логін або пароль",
  mfa_required: "Введіть одноразовий код (OTP)",
  invalid_otp: "Невірний або вже використаний код",
  too_many_attempts: "Забагато спроб. Спробуйте пізніше",
  account_locked: "Обліковий запис тимчасово заблоковано",
};

form.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const body = {
    username: document.getElementById("username").value,
    password: document.getElementById("password").value,
    otp: document.getElementById("otp").value || null,
  };
  const r = await fetch("/auth/login", {
    method: "POST", headers: {"Content-Type": "application/json"}, body: JSON.stringify(body),
  });
  const data = await r.json();
  if (r.ok) {
    // токен лише в пам'яті сторінки (не localStorage), щоб зменшити ризик крадіжки через XSS
    const me = await fetch("/auth/me", {headers: {Authorization: "Bearer " + data.access_token}});
    out.className = "ok";
    out.textContent = "Успішний вхід\n" + JSON.stringify(await me.json(), null, 2);
    return;
  }
  if (data.detail === "mfa_required" || data.detail === "invalid_otp") {
    otpBlock.hidden = false;
    document.getElementById("otp").focus();
  }
  out.className = "err";
  out.textContent = `${r.status}: ${MESSAGES[data.detail] || data.detail}`;
});
