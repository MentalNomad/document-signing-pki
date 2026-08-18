"use strict";

document.addEventListener("DOMContentLoaded", () => {
  for (const control of document.querySelectorAll("[data-reveal]")) {
    const target = document.getElementById(control.dataset.reveal);
    const update = () => target?.classList.toggle("revealed", control.checked);
    control.addEventListener("change", update);
    update();
  }

  for (const button of document.querySelectorAll(".copy-secret")) {
    button.addEventListener("click", async () => {
      const source = document.getElementById(button.dataset.target);
      if (!source) return;
      await navigator.clipboard.writeText(source.value);
      button.textContent = "Copied";
    });
  }

  for (const button of document.querySelectorAll("[data-pfx-target]")) {
    button.addEventListener("click", () => {
      const source = document.getElementById(button.dataset.pfxTarget);
      if (!source) return;
      const binary = atob(source.value.trim());
      const bytes = new Uint8Array(binary.length);
      for (let index = 0; index < binary.length; index += 1) bytes[index] = binary.charCodeAt(index);
      const url = URL.createObjectURL(new Blob([bytes], {type: "application/x-pkcs12"}));
      const anchor = document.createElement("a");
      anchor.href = url;
      anchor.download = button.dataset.filename || "credential.p12";
      anchor.click();
      URL.revokeObjectURL(url);
      bytes.fill(0);
    });
  }

  const secured = document.getElementById("secured-material");
  if (secured) {
    window.addEventListener("beforeunload", (event) => {
      if (!secured.checked) event.preventDefault();
    });
    for (const link of document.querySelectorAll(".guarded-navigation")) {
      link.addEventListener("click", (event) => {
        if (!secured.checked) {
          event.preventDefault();
          secured.focus();
        }
      });
    }
  }
});

window.addEventListener("pagehide", () => {
  for (const element of document.querySelectorAll(".secret-output")) element.value = "";
});
