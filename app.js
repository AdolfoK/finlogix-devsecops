// LogixPortal - consume la API LogixPay a traves del mismo ALB (rutas /api/* y /health)
"use strict";
let token = null; // se guarda solo en memoria (no en localStorage) para reducir exposicion

function el(id) { return document.getElementById(id); }

function cell(text) {
  const td = document.createElement("td");
  td.textContent = text; // textContent evita inyeccion de HTML (XSS)
  return td;
}

async function checkHealth() {
  try {
    const r = await fetch("/health", { cache: "no-store" });
    const d = await r.json();
    el("health").textContent = "API operativa - atendido por " + d.instance_id + " (" + d.az + ")";
  } catch (e) {
    el("health").textContent = "API no disponible";
  }
}

async function loadData() {
  const r = await fetch("/api/v1/liquidaciones", { headers: { Authorization: "Bearer " + token } });
  if (!r.ok) { el("login-msg").textContent = "Sesion invalida o expirada"; logout(); return; }
  const d = await r.json();
  el("served-by").textContent = "Usuario: " + d.usuario + " | Rol: " + d.rol + " | Nodo: " + d.atendido_por.instance_id + " (" + d.atendido_por.az + ")";
  const tbody = el("rows");
  tbody.replaceChildren();
  d.liquidaciones.forEach(function (l) {
    const tr = document.createElement("tr");
    [l.id, l.guia_despacho, l.transportista, l.cliente, l.monto_clp.toLocaleString("es-CL"), l.estado]
      .forEach(function (v) { tr.appendChild(cell(v)); });
    tbody.appendChild(tr);
  });
  el("login-card").classList.add("hidden");
  el("data-card").classList.remove("hidden");
}

function logout() {
  if (token) {
    // revoca la sesion en Cognito (GlobalSignOut) antes de olvidar el token
    fetch("/api/v1/auth/logout", { method: "POST", headers: { Authorization: "Bearer " + token } }).catch(function () {});
  }
  token = null;
  el("data-card").classList.add("hidden");
  el("login-card").classList.remove("hidden");
}

el("login-form").addEventListener("submit", async function (ev) {
  ev.preventDefault();
  el("login-msg").textContent = "";
  const r = await fetch("/api/v1/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username: el("username").value, password: el("password").value })
  });
  const d = await r.json();
  el("password").value = "";
  if (!r.ok) { el("login-msg").textContent = d.error || "Error de autenticacion"; return; }
  token = d.access_token;
  loadData();
});

el("logout").addEventListener("click", logout);
checkHealth();
