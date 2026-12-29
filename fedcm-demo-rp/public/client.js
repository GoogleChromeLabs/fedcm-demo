/*
 * Copyright 2026 Google LLC
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * NOTE: This is not an officially supported Google product
 */

export const $ = document.querySelector.bind(document);

let toastTimer;
let toastAnnounceTimer;

export function toast(message) {
  const sb = document.getElementById("snackbar");
  if (!sb) return;
  clearTimeout(toastTimer);
  clearTimeout(toastAnnounceTimer);

  const text = message || "An unexpected error occurred.";
  const show = () => {
    if (typeof sb.showPopover === "function") {
      if (!sb.matches(":popover-open")) {
        sb.showPopover();
      }
    } else {
      sb.classList.add("show");
    }
  };
  const hide = () => {
    if (typeof sb.hidePopover === "function") {
      if (sb.matches(":popover-open")) {
        sb.hidePopover();
      }
    } else {
      sb.classList.remove("show");
    }
  };

  // Open the top-layer popover first, then update live-region text on the next
  // tick so assistive technologies announce repeated notifications reliably.
  sb.textContent = "";
  show();
  toastAnnounceTimer = setTimeout(() => {
    sb.textContent = text;
  }, 50);

  toastTimer = setTimeout(() => {
    hide();
  }, 4000);
}

export const loading = {
  start() {
    $("#progress")?.classList.remove("hidden");
  },
  stop() {
    $("#progress")?.classList.add("hidden");
  },
};

export async function postJson(path, payload = {}) {
  const res = await fetch(path, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      "X-Requested-With": "XMLHttpRequest",
      "Content-Type": "application/json",
    },
    body: JSON.stringify(payload),
  });

  const result = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(result.error || "Request failed");
  }
  return result;
}

export async function signOutAndRedirect(
  message = "Signing out...",
  backPath = location.pathname,
) {
  loading.start();
  toast(message);
  try {
    await navigator.credentials?.preventSilentAccess?.();
  } catch (err) {
    console.error("preventSilentAccess failed:", err);
  }
  location.href = `/signout?back=${encodeURIComponent(backPath)}`;
}

function hasControlChar(value) {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code <= 0x1f || code === 0x7f) {
      return true;
    }
  }
  return false;
}

function parseSafeHttpsUrl(raw) {
  if (typeof raw !== "string" || !raw || hasControlChar(raw)) {
    return null;
  }
  try {
    const parsed = new URL(raw);
    return parsed.protocol === "https:" ? parsed.toString() : null;
  } catch {
    return null;
  }
}

/**
 * Safely renders the signed-in profile card using DOM APIs (no innerHTML XSS).
 */
export function renderSignedIn(
  container,
  user,
  { onSignOut, onDisconnect, payloadTitle, payloadData } = {},
) {
  if (!container) return;
  container.replaceChildren();

  const status = document.createElement("p");
  status.className = "signed-in-status";
  status.tabIndex = -1;
  status.textContent = "You are signed in!";
  container.appendChild(status);

  const safePictureUrl = parseSafeHttpsUrl(user.picture);
  if (safePictureUrl) {
    const img = document.createElement("img");
    img.src = safePictureUrl;
    img.alt = user.name ? `${user.name} avatar` : "User avatar";
    img.className = "picture";
    img.width = 64;
    img.height = 64;
    img.decoding = "async";
    img.referrerPolicy = "no-referrer";
    container.appendChild(img);
  }

  const label = document.createElement("p");
  label.className = "profile-name";
  label.textContent = user.name
    ? `${user.name} (${user.username})`
    : user.username;
  container.appendChild(label);

  if (user.iss) {
    const issuerNote = document.createElement("p");
    issuerNote.className = "instructions";
    issuerNote.textContent = `Issuer: ${user.iss}`;
    container.appendChild(issuerNote);
  }

  if (payloadData !== undefined) {
    if (payloadTitle) {
      const titleEl = document.createElement("p");
      titleEl.className = "instructions";
      titleEl.textContent = payloadTitle;
      container.appendChild(titleEl);
    }
    const pre = document.createElement("pre");
    pre.tabIndex = 0;
    const code = document.createElement("code");
    code.textContent = JSON.stringify(payloadData, null, 2);
    pre.appendChild(code);
    container.appendChild(pre);
  }

  const actions = document.createElement("div");
  actions.className = "button-row";

  if (onSignOut) {
    const signOutBtn = document.createElement("button");
    signOutBtn.type = "button";
    signOutBtn.className = "btn btn-filled";
    signOutBtn.textContent = "Sign-out";
    signOutBtn.addEventListener("click", onSignOut);
    actions.appendChild(signOutBtn);
  }

  if (onDisconnect) {
    const disconnectBtn = document.createElement("button");
    disconnectBtn.type = "button";
    disconnectBtn.className = "btn btn-text";
    disconnectBtn.textContent = "Disconnect";
    disconnectBtn.addEventListener("click", onDisconnect);
    actions.appendChild(disconnectBtn);
  }

  container.appendChild(actions);

  const hint = document.createElement("p");
  hint.className = "instructions";
  hint.append(
    "Sign-out calls ",
    Object.assign(document.createElement("code"), {
      textContent: "navigator.credentials.preventSilentAccess()",
    }),
    " to prevent auto-reauthentication; Disconnect calls ",
    Object.assign(document.createElement("code"), {
      textContent: "IdentityCredential.disconnect()",
    }),
    " to unlink the IdP account from this RP.",
  );
  container.appendChild(hint);
  status.focus({ preventScroll: true });
}
