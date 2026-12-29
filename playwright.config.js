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

import { defineConfig, devices } from "@playwright/test";

export default defineConfig({
  webServer: {
    command: "npm start",
    port: 8443,
    reuseExistingServer: true,
    timeout: 120 * 1000,
  },
  testDir: "./tests",
  testMatch: "**/*.spec.js",
  /* Run tests sequentially because demo servers share in-memory demo stores. */
  fullyParallel: false,
  workers: 1,
  /* Fail the build on CI if you accidentally left test.only in the source code. */
  forbidOnly: !!process.env.CI,
  /* Retry on CI only */
  retries: process.env.CI ? 2 : 0,
  /* Reporter to use. See https://playwright.dev/docs/test-reporters */
  reporter: process.env.CI ? [["list"], ["html", { open: "never" }]] : "html",
  /* Shared settings for all the projects below. See https://playwright.dev/docs/api/class-testoptions. */
  use: {
    /* Collect trace when retrying the failed test. See https://playwright.dev/docs/trace-viewer */
    trace: "on-first-retry",
    // FedCM browser UI requires headed Chromium (run under xvfb-run on headless Linux / CI).
    headless: false,
    ignoreHTTPSErrors: true,
    launchOptions: {
      args: process.env.CI
        ? ["--disable-dev-shm-usage", "--ignore-certificate-errors"]
        : ["--ignore-certificate-errors"],
    },
  },

  /* Configure projects for major browsers */
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
});
