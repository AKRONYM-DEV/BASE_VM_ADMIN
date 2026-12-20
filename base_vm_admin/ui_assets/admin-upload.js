"use strict";
document.addEventListener("DOMContentLoaded", () => {
  for (const form of document.querySelectorAll("form.admin-upload")) {
    form.addEventListener("submit", async event => {
      event.preventDefault();
      const file = form.querySelector('input[type="file"]').files[0];
      const out = form.querySelector(".upload-status");
      const button = form.querySelector("button");
      if (!file || file.size > Number(form.dataset.max)) {
        out.textContent = "Fichier absent ou trop volumineux.";
        return;
      }
      button.disabled = true;
      out.textContent = "Transfert en cours…";
      try {
        const response = await fetch(form.dataset.url, {method: "POST",
          headers: {"Content-Type": "application/octet-stream", "X-CSRF-Token": form.dataset.csrf},
          body: file, credentials: "same-origin", redirect: "error"});
        if (!response.ok) {
          let detail = "HTTP " + response.status;
          try { detail = (await response.json()).detail || detail; } catch (_) {}
          throw new Error(detail);
        }
        window.location.assign(form.dataset.return + "?queued=1");
      } catch (error) {
        out.textContent = "Transfert impossible : " + error.message;
        button.disabled = false;
      }
    });
  }
});
