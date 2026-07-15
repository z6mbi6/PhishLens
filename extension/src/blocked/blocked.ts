import { MESSAGE } from "../shared/messages";
import { webext } from "../shared/browser";

interface BlockedDetails {
  ok: boolean;
  hostname?: string;
  source?: string;
  error?: string;
}

const token = new URL(location.href).searchParams.get("token") ?? "";
const hostname = document.getElementById("hostname")!;
const source = document.getElementById("source")!;
const errorBox = document.getElementById("error")!;
const allow = document.getElementById("allow") as HTMLButtonElement;

function showError(message: string): void {
  errorBox.textContent = message;
  errorBox.classList.remove("hidden");
}

async function loadDetails(): Promise<void> {
  const response = await webext.runtime.sendMessage({ type: MESSAGE.shieldBlockedDetails, token }) as BlockedDetails;
  if (!response.ok || !response.hostname) {
    hostname.textContent = "This block record has expired";
    allow.disabled = true;
    showError(response.error ?? "Return to safety or scan the site again.");
    return;
  }
  hostname.textContent = response.hostname;
  source.textContent = response.source ? `Matched by ${response.source}` : "Authenticated local threat pack";
}

document.getElementById("back")!.addEventListener("click", () => {
  if (history.length > 1) history.back();
  else location.replace("about:blank");
});

allow.addEventListener("click", () => {
  void (async () => {
    allow.disabled = true;
    const response = await webext.runtime.sendMessage({ type: MESSAGE.shieldAllowOnce, token }) as { ok: boolean; error?: string };
    if (!response.ok) {
      allow.disabled = false;
      showError(response.error ?? "The one-time exception could not be created.");
    }
  })().catch((error: unknown) => {
    allow.disabled = false;
    showError(error instanceof Error ? error.message : "The one-time exception could not be created.");
  });
});

document.getElementById("settings")!.addEventListener("click", () => void webext.runtime.openOptionsPage());

void loadDetails().catch((error: unknown) => {
  hostname.textContent = "This block record is unavailable";
  allow.disabled = true;
  showError(error instanceof Error ? error.message : "Return to safety or scan the site again.");
});
