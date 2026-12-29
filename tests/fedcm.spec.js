/*
 * @license
 * Copyright 2019 Google LLC All rights reserved.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License
 *
 *
 * NOTE: This is not an officially supported Google product
 */

import { test, expect } from "@playwright/test";

const RP_URL = process.env.RP_URL || "https://fedcm-demo-rp.localhost:8443";
const IDP1_URL =
  process.env.IDP1_URL || "https://fedcm-demo-idp.localhost:8443";
const IDP2_URL =
  process.env.IDP2_URL || "https://fedcm-demo-idp-2.localhost:8443";

const EXPECTED_IDP1_TITLE = `Sign in to ${new URL(RP_URL).hostname} with ${new URL(IDP1_URL).hostname}`;

async function signInIdp(
  page,
  {
    idpUrl = IDP1_URL,
    username = "demo@example.com",
    status = "signed_in",
  } = {},
) {
  await page.goto(`${idpUrl}/login`);
  await expect(page.getByRole("heading", { name: "Sign-in" })).toBeVisible();

  await page.locator('input[name="username"]').fill(username);
  await page.getByRole("button", { name: "Continue" }).click();

  await expect(page.getByText("Enter a password")).toBeVisible();
  await page.locator('select[name="status"]').selectOption(status);
  await page.getByRole("button", { name: "Sign-In", exact: true }).click();

  await expect(page.getByText(`Welcome, ${username}!`)).toBeVisible();
  if (status !== "signed_in") {
    await expect(page.locator('select[name="status"]')).toHaveValue(status);
  }
}

async function resetIdpAccountStatus(
  page,
  {
    idpUrl = IDP1_URL,
    username = "demo@example.com",
    status = "signed_in",
  } = {},
) {
  try {
    // Run inside the browser so RFC 6761 *.localhost resolution works on all hosts.
    await page.goto(`${idpUrl}/`, { waitUntil: "domcontentloaded" });
    await page.evaluate(
      async ({ targetUser, targetStatus }) => {
        await fetch("/auth/username", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "XMLHttpRequest",
          },
          body: JSON.stringify({ username: targetUser }),
        });
        await fetch("/auth/password", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-Requested-With": "XMLHttpRequest",
          },
          body: JSON.stringify({
            password: "demo-password",
            status: targetStatus,
          }),
        });
      },
      { targetUser: username, targetStatus: status },
    );
  } catch {
    // Best-effort cleanup so a mid-test failure never leaves demo state dirty.
  }
}

async function createFedCmSession(page) {
  let disposed = false;
  const sessions = new Map();
  const dialogSessions = new Map();
  const seenDialogIds = new Set();
  const attachedFrames = new Set();
  const attachingFrames = new Set();
  const retryFrames = new Set();
  const bufferedDialogs = [];
  const waiters = [];

  const onDialogShown = (payload, sourceSession) => {
    if (seenDialogIds.has(payload.dialogId)) {
      return;
    }
    seenDialogIds.add(payload.dialogId);
    dialogSessions.set(payload.dialogId, sourceSession);

    const idx = waiters.findIndex(
      (waiter) =>
        !waiter.dialogType || waiter.dialogType === payload.dialogType,
    );
    if (idx !== -1) {
      const waiter = waiters.splice(idx, 1)[0];
      clearTimeout(waiter.timer);
      waiter.resolve(payload);
    } else {
      bufferedDialogs.push(payload);
    }
  };

  const registerSession = async (session) => {
    const listener = (payload) => onDialogShown(payload, session);
    sessions.set(session, listener);
    session.on("FedCm.dialogShown", listener);
    await session.send("FedCm.enable", { disableRejectionDelay: true });
  };

  const mainSession = await page.context().newCDPSession(page);
  await registerSession(mainSession);

  // Attach FedCM CDP sessions to cross-origin iframes (OOPIFs), which have
  // their own DevToolsAgentHost in Chromium.
  const attachOopifFrame = async (frame) => {
    if (disposed || frame === page.mainFrame() || attachedFrames.has(frame)) {
      return;
    }
    if (attachingFrames.has(frame)) {
      retryFrames.add(frame);
      return;
    }
    attachingFrames.add(frame);
    try {
      const childSession = await page.context().newCDPSession(frame);
      if (disposed) {
        await childSession.detach().catch(() => {});
        return;
      }
      await registerSession(childSession);
      attachedFrames.add(frame);
    } catch {
      // Same-origin or pre-commit frames share the parent CDP session.
    } finally {
      attachingFrames.delete(frame);
      if (!disposed && retryFrames.has(frame) && !attachedFrames.has(frame)) {
        retryFrames.delete(frame);
        void attachOopifFrame(frame);
      }
    }
  };

  const onFrameEvent = (frame) => {
    void attachOopifFrame(frame);
  };
  page.on("frameattached", onFrameEvent);
  page.on("framenavigated", onFrameEvent);
  for (const frame of page.frames()) {
    await attachOopifFrame(frame);
  }

  const waitForDialog = ({ dialogType, timeout = 10_000 } = {}) => {
    const existingIdx = bufferedDialogs.findIndex(
      (dialog) => !dialogType || dialog.dialogType === dialogType,
    );
    if (existingIdx !== -1) {
      return Promise.resolve(bufferedDialogs.splice(existingIdx, 1)[0]);
    }
    return new Promise((resolve, reject) => {
      const waiter = { dialogType, resolve, reject, timer: null };
      waiter.timer = setTimeout(() => {
        const i = waiters.indexOf(waiter);
        if (i !== -1) {
          waiters.splice(i, 1);
        }
        reject(
          new Error(
            `Timeout: FedCm.dialogShown (${dialogType || "any"}) did not fire in ${timeout}ms`,
          ),
        );
      }, timeout);
      waiters.push(waiter);
    });
  };

  const getSessionForDialog = (dialogId) =>
    dialogSessions.get(dialogId) || mainSession;

  const selectAccount = (dialogId, accountIndex = 0) =>
    getSessionForDialog(dialogId).send("FedCm.selectAccount", {
      dialogId,
      accountIndex,
    });

  const clickDialogButton = (dialogId, dialogButton) =>
    getSessionForDialog(dialogId).send("FedCm.clickDialogButton", {
      dialogId,
      dialogButton,
    });

  const dispose = async () => {
    disposed = true;
    page.off("frameattached", onFrameEvent);
    page.off("framenavigated", onFrameEvent);
    for (const [session, listener] of sessions.entries()) {
      session.off("FedCm.dialogShown", listener);
      await session.send("FedCm.resetCooldown").catch(() => {});
      await session.detach().catch(() => {});
    }
    sessions.clear();
    dialogSessions.clear();
  };

  return { waitForDialog, selectAccount, clickDialogButton, dispose };
}

test.describe("FedCM E2E Suite", () => {
  test.beforeEach(({ browserName }) => {
    test.skip(
      browserName !== "chromium",
      "FedCM CDP automation requires Chromium",
    );
  });

  test("1. Passive FedCM sign-in (/), RP /home, and sign-out", async ({
    page,
  }, testInfo) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/`);
      await expect(
        page.getByRole("heading", { name: /Passive Mode/i }),
      ).toBeVisible();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);
      expect(dialog.accounts[0].name).toBe("Elisa Beckett");
      if (testInfo.project.use.headless === false) {
        expect(dialog.title).toBe(EXPECTED_IDP1_TITLE);
      }

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();

      const homeRes = await page.goto(`${RP_URL}/home`);
      expect(homeRes?.status()).toBe(200);
      await expect(
        page.getByRole("heading", { name: /Elisa Beckett/ }),
      ).toBeVisible();

      await page.getByRole("button", { name: "Sign-out" }).click();
      await page.waitForURL(`${RP_URL}/`);

      const signedOutStatus = await page.evaluate(async () => {
        const res = await fetch("/home", { redirect: "manual" });
        return res.status;
      });
      expect([302, 303, 307, 401]).toContain(signedOutStatus);
    } finally {
      await fedcm.dispose();
    }
  });

  test("2. FedCM mismatch flow (session_expired -> ConfirmIdpLogin -> re-login -> AccountChooser)", async ({
    page,
  }, testInfo) => {
    await signInIdp(page, {
      idpUrl: IDP1_URL,
      username: "demo@example.com",
      status: "session_expired",
    });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/`);
      await expect(
        page.getByRole("heading", { name: /Passive Mode/i }),
      ).toBeVisible();

      const mismatchDialog = await fedcm.waitForDialog({
        dialogType: "ConfirmIdpLogin",
      });
      expect(mismatchDialog.accounts.length).toBe(0);
      if (testInfo.project.use.headless === false) {
        expect(mismatchDialog.title).toBe(EXPECTED_IDP1_TITLE);
      }

      const idpPagePromise = page.context().waitForEvent("page");
      await fedcm.clickDialogButton(
        mismatchDialog.dialogId,
        "ConfirmIdpLoginContinue",
      );
      const idpPage = await idpPagePromise;
      await idpPage.waitForLoadState("domcontentloaded");

      await expect(idpPage).toHaveURL(/\/login(?:\?|$)/);
      await expect(
        idpPage.getByRole("heading", { name: "Sign-in" }),
      ).toBeVisible();
      await idpPage.locator('input[name="username"]').fill("demo@example.com");
      await idpPage.getByRole("button", { name: "Continue" }).click();
      await expect(idpPage.getByText("Enter a password")).toBeVisible();
      await expect(
        idpPage.locator('input[type="text"][name="username"][readonly]'),
      ).toHaveValue("demo@example.com");
      await idpPage.locator('select[name="status"]').selectOption("signed_in");
      await idpPage
        .getByRole("button", { name: "Sign-In", exact: true })
        .click();

      const accountDialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(accountDialog.accounts.length).toBeGreaterThanOrEqual(1);
      expect(accountDialog.accounts[0].name).toBe("Elisa Beckett");

      await fedcm.selectAccount(accountDialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await fedcm.dispose();
      await resetIdpAccountStatus(page, {
        idpUrl: IDP1_URL,
        username: "demo@example.com",
        status: "signed_in",
      });
    }
  });

  test("3. Active Mode (/active-mode) sign-in and sign-out redirect", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/active-mode`);
      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();

      const signOutResponse = page.waitForResponse(
        (res) => new URL(res.url()).pathname === "/signout",
        { timeout: 10_000 },
      );
      await page.getByRole("button", { name: "Sign-out" }).click();
      await signOutResponse;

      await expect(page).toHaveURL(`${RP_URL}/active-mode`);
      await expect(page.locator("#sign-in")).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test("4. Multi-IdP Passive (/multi-idp) displays distinct IdP 1 & IdP 2 accounts", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });
    await signInIdp(page, { idpUrl: IDP2_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/multi-idp`);

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBe(2);

      const accountNames = dialog.accounts
        .map((account) => account.name)
        .sort();
      expect(accountNames).toEqual(["Alex Rivera", "Elisa Beckett"]);

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test("5. Domain Hint Active (/domain-hint) filters account with no unexpected popup and supports switching via /login popup", async ({
    page,
  }) => {
    await signInIdp(page, {
      idpUrl: IDP1_URL,
      username: "demo@allowed-domain.example",
    });

    const fedcm = await createFedCmSession(page);
    let unexpectedPopup = false;
    const onPopup = () => {
      unexpectedPopup = true;
    };
    page.context().on("page", onPopup);

    try {
      await page.goto(`${RP_URL}/domain-hint`);
      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBe(1);
      expect(dialog.accounts[0].email).toBe("demo@allowed-domain.example");

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
      expect(unexpectedPopup).toBe(false);
    } finally {
      page.context().off("page", onPopup);
      await fedcm.dispose();
    }

    // Now start signed in with a non-matching domain account and verify Chrome
    // opens the dedicated /login popup so the user can switch accounts directly.
    await signInIdp(page, {
      idpUrl: IDP1_URL,
      username: "demo@example.com",
    });

    const switchFedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/domain-hint`);
      const popupPromise = page.context().waitForEvent("page");
      await page.locator("#sign-in").click();

      const idpPopup = await popupPromise;
      await idpPopup.waitForLoadState("domcontentloaded");
      await expect(idpPopup).toHaveURL(/\/login(?:\?|$)/);
      await expect(
        idpPopup.getByRole("heading", { name: "Sign-in" }),
      ).toBeVisible();

      await idpPopup
        .locator('input[name="username"]')
        .fill("demo@allowed-domain.example");
      await idpPopup.getByRole("button", { name: "Continue" }).click();
      await expect(idpPopup.getByText("Enter a password")).toBeVisible();
      await idpPopup
        .getByRole("button", { name: "Sign-In", exact: true })
        .click();

      const switchedDialog = await switchFedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(switchedDialog.accounts.length).toBe(1);
      expect(switchedDialog.accounts[0].email).toBe(
        "demo@allowed-domain.example",
      );

      await switchFedcm.selectAccount(switchedDialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await switchFedcm.dispose();
    }
  });

  test("6. JSON Assertion Response (/json-response) renders JSON token payload", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/json-response`);

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      await fedcm.selectAccount(dialog.dialogId, 0);

      await expect(page.getByText("You are signed in!")).toBeVisible();
      await expect(page.locator("#profile")).toContainText(
        '"this_is_a_json": true',
      );
    } finally {
      await fedcm.dispose();
    }
  });

  test("7. Continuation API (/authorization) opens consent popup and completes sign-in", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/authorization`);
      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });

      const authPopupPromise = page.context().waitForEvent("page");
      await fedcm.selectAccount(dialog.dialogId, 0);
      const authPopup = await authPopupPromise;

      await expect(authPopup).toHaveURL(/\/authorization/);
      await authPopup.getByRole("button", { name: "Accept" }).click();

      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test("8. Cross-origin iframe (/iframe) triggers FedCM from IdP 2 iframe", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/iframe`);

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);

      await fedcm.selectAccount(dialog.dialogId, 0);

      const iframe = page.frameLocator("iframe");
      await expect(iframe.getByText(/You are signed in/i)).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test("9. Multiple Accounts (multiple-accounts) displays 3 accounts without crashing", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "multiple-accounts" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/`);

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBe(3);

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test("10. Error API (/error-api) shows Error dialog and renders IdentityCredentialError details", async ({
    page,
  }) => {
    let fedcm;
    try {
      await signInIdp(page, {
        idpUrl: IDP1_URL,
        username: "demo@example.com",
        status: "access_denied",
      });

      fedcm = await createFedCmSession(page);

      await page.goto(`${RP_URL}/error-api`);
      await expect(
        page.getByRole("heading", { name: /Error API/i }),
      ).toBeVisible();

      await page.locator("#sign-in").click();

      const accountDialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(accountDialog.accounts.length).toBeGreaterThanOrEqual(1);
      await fedcm.selectAccount(accountDialog.dialogId, 0);

      const errorDialog = await fedcm.waitForDialog({
        dialogType: "Error",
      });
      expect(errorDialog.dialogType).toBe("Error");
      await fedcm.clickDialogButton(errorDialog.dialogId, "ErrorGotIt");

      const errorDetails = page.locator("#error-details");
      await expect(errorDetails).toBeVisible();
      await expect(errorDetails).toContainText("IdentityCredentialError");
      await expect(errorDetails).toContainText("access_denied");

      const errorLink = errorDetails.locator(
        'a[href*="error.html?type=access_denied"]',
      );
      await expect(errorLink).toBeVisible();
      await expect(errorLink).toHaveAttribute(
        "href",
        `${IDP1_URL}/error.html?type=access_denied`,
      );
    } finally {
      await fedcm?.dispose();
      await resetIdpAccountStatus(page, {
        idpUrl: IDP1_URL,
        username: "demo@example.com",
        status: "signed_in",
      });
    }
  });

  test("11. Custom Account Labels (/account-labels) filters accounts by selected configURL", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "multiple-accounts" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/account-labels`);
      await expect(
        page.getByRole("heading", { name: /Custom Account Labels/i }),
      ).toBeVisible();

      const developerRadio = page.getByRole("radio", {
        name: /Developer accounts/i,
      });
      await developerRadio.check();
      await expect(developerRadio).toBeChecked();

      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBe(2);

      const accountNames = dialog.accounts
        .map((account) => account.name)
        .sort();
      expect(accountNames).toEqual(["Eiji Kitamura", "John Doe"]);

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test("12. Storage Access API (/storage-access) renders IdP iframe, completes FedCM sign-in, and grants storage access", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/storage-access`);
      await expect(
        page.getByRole("heading", { name: /Storage Access API/i }),
      ).toBeVisible();

      const iframe = page.frameLocator("iframe.demo-iframe");
      await expect(iframe.locator("#check-saa")).toBeVisible();
      await expect(iframe.locator("#request-saa")).toBeVisible();
      await expect(iframe.locator("#saa-status")).not.toHaveText("Checking...");

      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();

      await iframe.locator("#request-saa").click();
      await expect(iframe.locator("#request-result")).toContainText("Granted");
      await expect(iframe.locator("#saa-status")).toContainText("true");
      await expect(iframe.locator("#cookie-status")).toContainText(
        "demo@example.com",
      );
    } finally {
      await fedcm.dispose();
    }
  });

  test("13. Login Hint (/login-hint) filters multiple-accounts to matching account", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "multiple-accounts" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/login-hint`);
      await expect(
        page.getByRole("heading", { name: "FedCM RP Demo: Login Hint" }),
      ).toBeVisible();

      await page.locator("#login-hint-input").fill("agektmr");
      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBe(1);
      expect(dialog.accounts[0].name).toBe("Eiji Kitamura");

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
      await expect(page.locator("#profile")).toContainText("Eiji Kitamura");
    } finally {
      await fedcm.dispose();
    }
  });

  test('14. RP Context Strings (/context) uses "Sign up" dialog title for context="signup"', async ({
    page,
  }, testInfo) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/context`);
      await expect(
        page.getByRole("heading", {
          name: "FedCM RP Demo: RP Context Strings",
        }),
      ).toBeVisible();

      await page.locator('input[name="context"][value="signup"]').check();
      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);
      if (testInfo.project.use.headless === false) {
        expect(dialog.title).toMatch(/^Sign up\b/i);
      }

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test('15. Auto-Reauthn (/auto-reauthn) supports mediation="required", session clear without preventSilentAccess, and explains silent rejection', async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/auto-reauthn`);
      await expect(
        page.getByRole("heading", {
          name: "FedCM RP Demo: Auto-Reauthentication & Mediation Modes",
        }),
      ).toBeVisible();

      await page.locator('input[name="mediation"][value="required"]').check();
      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
      await expect(page.locator("#profile")).toContainText(
        '"credential.isAutoSelected": false',
      );
      await expect(page.locator("#profile")).toContainText(
        '"fedcm_meta.is_auto_selected": false',
      );

      // Clear RP session without calling preventSilentAccess()
      await page.locator("#clear-session").click();
      await expect(page).toHaveURL(`${RP_URL}/auto-reauthn`);
      await expect(page.locator("#sign-in")).toBeVisible();

      // Opt out via preventSilentAccess() and confirm silent mediation renders guidance note
      await page.locator("#prevent-silent-access").click();
      await page.locator('input[name="mediation"][value="silent"]').check();
      await page.locator("#sign-in").click();

      const statusNote = page.locator("#status-note");
      await expect(statusNote).toBeVisible();
      await expect(statusNote).toContainText('mediation: "silent" rejected');
      await expect(statusNote).toContainText("DevTools Console");
    } finally {
      await fedcm.dispose();
    }
  });

  test("16. IdP Links (/idp-links) completes active-mode sign-in end-to-end", async ({
    page,
  }) => {
    const pageErrors = [];
    page.on("pageerror", (err) => pageErrors.push(err));

    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/idp-links`);
      await expect(
        page.getByRole("heading", { name: /FedCM RP Demo: IdP Links/i }),
      ).toBeVisible();
      await expect(page.locator("#disconnect-first")).toBeVisible();

      await page.locator("#sign-in").click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
      expect(pageErrors).toEqual([]);
    } finally {
      await fedcm.dispose();
    }
  });

  test("17. Flagged demos (/idp-registration, /lightweight) render with zero JS pageErrors", async ({
    page,
  }) => {
    const pageErrors = [];
    page.on("pageerror", (err) => pageErrors.push(err));

    const regRes = await page.goto(`${RP_URL}/idp-registration`);
    expect(regRes?.status()).toBe(200);
    await expect(
      page.getByRole("heading", {
        name: /FedCM RP Demo: IdP Registration API/i,
      }),
    ).toBeVisible();
    await expect(page.locator("#sign-in")).toBeVisible();

    const lwRes = await page.goto(`${RP_URL}/lightweight`);
    expect(lwRes?.status()).toBe(200);
    await expect(
      page.getByRole("heading", {
        name: /FedCM RP Demo: Lightweight FedCM \(Accounts Push\)/i,
      }),
    ).toBeVisible();
    await expect(page.locator("#sign-in")).toBeVisible();

    expect(pageErrors).toEqual([]);
  });

  test("18. Alternative Fields (/alternative-fields) verifies username+tel disclosure, returning-user Disconnect prompt, and fields: [] idempotently", async ({
    page,
  }) => {
    await signInIdp(page, { idpUrl: IDP1_URL, username: "demo@example.com" });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/alternative-fields`);
      await expect(
        page.getByRole("heading", { name: /Alternative Fields/i }),
      ).toBeVisible();

      // (a) Sign in and disconnect first so starting approval state is always
      // deterministic regardless of prior runs or CI retries.
      await page.locator('[data-preset="username,tel"]').click();
      await page.locator("#sign-in").click();
      const initialDialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      await fedcm.selectAccount(initialDialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();

      await page.getByRole("button", { name: "Disconnect" }).click();
      await expect(page).toHaveURL(`${RP_URL}/alternative-fields`);
      await expect(page.locator("#sign-in")).toBeVisible();

      // (b) First-time sign-in with username + tel verifies disclosure_shown_for
      // and approves RP_URL on demo@example.com.
      await page.locator('[data-preset="username,tel"]').click();
      await page.locator("#sign-in").click();
      const disclosedDialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      await fedcm.selectAccount(disclosedDialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();

      const disclosedPayload = JSON.parse(
        await page.locator("#profile pre code").textContent(),
      );
      expect(disclosedPayload["fedcm_meta.disclosure_shown_for"]).toEqual(
        expect.arrayContaining(["username", "tel"]),
      );

      // (c) Reload without disconnecting and sign in again to verify the
      // returning-user .status-note Disconnect prompt and empty disclosure_shown_for.
      await page.goto(`${RP_URL}/alternative-fields`);
      await expect(page.locator("#sign-in")).toBeVisible();

      await page.locator('[data-preset="username,tel"]').click();
      await page.locator("#sign-in").click();
      const returningDialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      await fedcm.selectAccount(returningDialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();

      const statusNote = page.locator("#profile .status-note");
      await expect(statusNote).toBeVisible();
      await expect(statusNote).toContainText("Disconnect");

      const returningPayload = JSON.parse(
        await page.locator("#profile pre code").textContent(),
      );
      expect(returningPayload["fedcm_meta.disclosure_shown_for"]).toEqual([]);

      // (d) Disconnect again and request fields: [] to suppress disclosure text.
      await page.getByRole("button", { name: "Disconnect" }).click();
      await expect(page).toHaveURL(`${RP_URL}/alternative-fields`);
      await expect(page.locator("#sign-in")).toBeVisible();

      await page.locator('[data-preset=""]').click();
      await page.locator("#sign-in").click();
      const emptyFieldsDialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      await fedcm.selectAccount(emptyFieldsDialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();

      const emptyFieldsPayload = JSON.parse(
        await page.locator("#profile pre code").textContent(),
      );
      expect(emptyFieldsPayload["fedcm_meta.disclosure_shown_for"]).toEqual([]);
    } finally {
      // Restore demo@example.com approval for RP_URL so subsequent tests and
      // repeated runs start with clean seed-equivalent state.
      try {
        await page.goto(`${RP_URL}/active-mode`);
        await page.locator("#sign-in").click();
        const restoreDialog = await fedcm.waitForDialog({
          dialogType: "AccountChooser",
        });
        await fedcm.selectAccount(restoreDialog.dialogId, 0);
        await expect(page.getByText("You are signed in!")).toBeVisible();
      } catch {
        // Best-effort cleanup if the browser context already closed on failure.
      } finally {
        await fedcm.dispose();
      }
    }
  });

  test("19. Personalized Sign-In Button (/button) renders fresh-visitor fallback button without redirect loop and completes active-mode FedCM via postMessage", async ({
    page,
  }) => {
    const pageErrors = [];
    page.on("pageerror", (err) => pageErrors.push(err));

    const freshUsername = `button-fresh-${Date.now()}@example.com`;
    await signInIdp(page, { idpUrl: IDP1_URL, username: freshUsername });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/button`);
      await expect(
        page.getByRole("heading", { name: /Personalized Sign-In Button/i }),
      ).toBeVisible();

      const iframeEl = page.locator("iframe.button-iframe");
      await expect(iframeEl).toBeVisible();

      const iframe = page.frameLocator("iframe.button-iframe");
      const fallbackButton = iframe.getByRole("button", {
        name: "Sign in with IdP",
      });
      await expect(fallbackButton).toBeVisible();

      // Ensure the iframe stayed at /iframe with no redirect loop to /login or /home.
      const buttonFrame = page
        .frames()
        .find((frame) => frame.url().startsWith(`${IDP1_URL}/`));
      expect(buttonFrame?.url()).toBe(`${IDP1_URL}/iframe`);

      await fallbackButton.click();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBeGreaterThanOrEqual(1);
      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
      expect(pageErrors).toEqual([]);
    } finally {
      await fedcm.dispose();
    }
  });

  test("20. Domain Hint Passive (/domain-hint-passive) displays Domain Demo and completes passive sign-in", async ({
    page,
  }) => {
    await signInIdp(page, {
      idpUrl: IDP1_URL,
      username: "demo@allowed-domain.example",
    });

    const fedcm = await createFedCmSession(page);
    try {
      await page.goto(`${RP_URL}/domain-hint-passive`);
      await expect(
        page.getByRole("heading", { name: /Domain Hint \(Passive\)/i }),
      ).toBeVisible();

      const dialog = await fedcm.waitForDialog({
        dialogType: "AccountChooser",
      });
      expect(dialog.accounts.length).toBe(1);
      expect(dialog.accounts[0].name).toBe("Domain Demo");
      expect(dialog.accounts[0].email).toBe("demo@allowed-domain.example");

      await fedcm.selectAccount(dialog.dialogId, 0);
      await expect(page.getByText("You are signed in!")).toBeVisible();
    } finally {
      await fedcm.dispose();
    }
  });

  test("21. Menu (/menu) and legal pages (/privacy_policy.html, /terms_of_service.html) render cleanly with zero pageerror or CSP/Trusted Types console errors", async ({
    page,
  }) => {
    const pageErrors = [];
    const cspOrConsoleErrors = [];
    page.on("pageerror", (err) => pageErrors.push(err.message));
    page.on("console", (msg) => {
      const text = msg.text();
      if (
        msg.type() === "error" ||
        /Content Security Policy|TrustedScript|TrustedHTML|Trusted Types/i.test(
          text,
        )
      ) {
        cspOrConsoleErrors.push(`${msg.type()}: ${text}`);
      }
    });

    const menuRes = await page.goto(`${RP_URL}/menu`);
    expect(menuRes?.status()).toBe(200);
    await expect(
      page.getByRole("heading", { level: 1, name: /FedCM RP Demos/i }),
    ).toBeVisible();
    const menuHrefs = await page
      .locator("nav a[href]")
      .evaluateAll((links) => links.map((a) => a.getAttribute("href")));
    expect(menuHrefs.length).toBeGreaterThanOrEqual(20);
    expect(menuHrefs).toContain("/");
    expect(menuHrefs).toContain("/alternative-fields");
    expect(menuHrefs).toContain("/button");
    expect(menuHrefs).toContain("/domain-hint-passive");
    for (const href of menuHrefs) {
      expect(href).toMatch(/^(?:\/|https?:\/\/)/);
    }

    for (const legalPath of [
      "/privacy_policy.html",
      "/terms_of_service.html",
    ]) {
      const res = await page.goto(`${RP_URL}${legalPath}`);
      expect(res?.status()).toBe(200);
      await expect(page.locator("h1")).toBeVisible();
      await expect(page.locator('a[href="/"]').first()).toBeVisible();
    }

    expect(pageErrors).toEqual([]);
    expect(cspOrConsoleErrors).toEqual([]);
  });
});
