"use strict";
/* Suivi d'une opération sur un écran commun : l'écran se met à jour seul et supporte le redémarrage de l'interface.
   Actif seulement si l'écran contient [data-autorefresh] (délai en secondes). */
document.addEventListener("click", event => {
  const button = event.target.closest(".admin-screen [data-ask]");
  if (button && button.form && button.form.checkValidity() && !window.confirm(button.dataset.ask)) event.preventDefault();
});
document.addEventListener("DOMContentLoaded", () => {
  const marker = () => document.querySelector(".admin-screen [data-autorefresh]");
  if (!marker()) return;
  const delay = () => Math.max(2, Number((marker() || {dataset: {}}).dataset.autorefresh) || 5) * 1000;
  const title = item => (item.querySelector("summary") || item).textContent.trim();
  function waiting(on) {
    let box = document.getElementById("admin-restart");
    if (on && !box) {
      box = document.createElement("div");
      box.id = "admin-restart"; box.className = "flash warn"; box.setAttribute("role", "status");
      box.textContent = "L'interface redémarre : cette page reprend toute seule.";
      const screen = document.querySelector(".admin-screen");
      screen.parentNode.insertBefore(box, screen);
    } else if (!on && box) box.remove();
  }
  async function poll() {
    try {
      const reply = await fetch(location.pathname, {credentials: "same-origin", cache: "no-store"});
      if (reply.redirected && new URL(reply.url).pathname !== location.pathname) { location.assign(reply.url); return; }
      if (!reply.ok) throw new Error("HTTP " + reply.status);
      const next = new DOMParser().parseFromString(await reply.text(), "text/html").querySelector(".admin-screen");
      if (!next) throw new Error("écran absent");
      if (!next.querySelector("[data-autorefresh]")) { location.replace(location.pathname); return; }
      const current = document.querySelector(".admin-screen");
      const state = new Map([...current.querySelectorAll("details")].map(item => [title(item), item.open]));
      next.querySelectorAll("details").forEach(item => { if (state.has(title(item))) item.open = state.get(title(item)); });
      current.replaceWith(document.adoptNode(next));
      document.querySelectorAll(".admin-screen pre[data-log]").forEach(log => { log.scrollTop = log.scrollHeight; });
      waiting(false);
    } catch (error) { waiting(true); }
    setTimeout(poll, delay());
  }
  setTimeout(poll, delay());
});
/* Compte à rebours de confirmation (Administration › Réseau). */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".admin-screen [data-countdown]").forEach(item => {
    const end = Date.now() + Number(item.dataset.countdown) * 1000;
    const tick = () => {
      const left = Math.max(0, Math.round((end - Date.now()) / 1000));
      item.textContent = left >= 60 ? `${Math.floor(left / 60)} min ${String(left % 60).padStart(2, "0")} s` : `${left} s`;
      if (left) setTimeout(tick, 1000);
    };
    tick();
  });
});
/* Comptes locaux : le champ mot de passe n'apparaît que pour l'action « Nouveau mot de passe ». */
document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll(".admin-screen form.inline-form select[name=action]").forEach(select => {
    const field = select.form.querySelector("input[name=password]");
    if (!field) return;
    const update = () => {
      const on = select.value === "reset_password";
      field.hidden = !on; field.required = on; field.placeholder = "nouveau mot de passe";
      if (!on) field.value = "";
    };
    select.addEventListener("change", update); update();
  });
});
