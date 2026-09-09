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

  for (const form of document.querySelectorAll(".bundle-import")) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const file = form.querySelector('input[type="file"][name="bundle"]')?.files?.[0];
      const token = form.querySelector('input[name="csrf_token"]')?.value;
      const replace = form.querySelector('input[name="replace_existing"]')?.checked;
      if (!file || !token || !replace) return;
      const submit = form.querySelector('button[type="submit"]');
      if (submit) submit.disabled = true;
      try {
        if (form.dataset.previewEndpoint && !form.dataset.previewDigest) {
          const previewResponse = await fetch(form.dataset.previewEndpoint, {
            method: "POST",
            headers: {
              "Content-Type": "application/zip",
              "X-CSRF-Token": token,
              "X-Corpsec-Replace": "yes",
            },
            body: await file.arrayBuffer(),
            credentials: "same-origin",
          });
          const preview = await previewResponse.json();
          const output = form.querySelector(".import-preview");
          if (output) {
            output.hidden = false;
            output.textContent = [
              `PKI: ${preview.pki_id || "unavailable"}`,
              `Incoming revision: ${preview.revision ?? "unavailable"}`,
              `Certificates: ${preview.certificate_count ?? "unavailable"}`,
              `CRLs: ${preview.crl_count ?? "unavailable"}`,
              `Recorded revocations: ${preview.revocation_count ?? "unavailable"}`,
              `Result: ${preview.message || "Preview unavailable"}`,
            ].join("\n");
          }
          if (!previewResponse.ok || !preview.allowed) return;
          form.dataset.previewDigest = preview.bundle_sha256;
          if (submit) submit.textContent = "Confirm maintenance import";
          return;
        }
        const response = await fetch(form.dataset.endpoint, {
          method: "POST",
          headers: {
            "Content-Type": "application/zip",
            "X-CSRF-Token": token,
            "X-Corpsec-Replace": "yes",
            ...(form.dataset.previewDigest
              ? {"X-Corpsec-Preview-SHA256": form.dataset.previewDigest}
              : {}),
          },
          body: await file.arrayBuffer(),
          credentials: "same-origin",
        });
        document.open();
        document.write(await response.text());
        document.close();
      } finally {
        if (submit) submit.disabled = false;
      }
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
  for (const element of document.querySelectorAll(".secret-output")) {
    element.value = "";
    element.defaultValue = "";
    element.textContent = "";
  }
});
