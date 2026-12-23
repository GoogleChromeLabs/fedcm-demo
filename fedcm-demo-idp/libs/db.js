/*
 * @license
 * Copyright 2026 Google LLC All rights reserved.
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
 * NOTE: This is not an officially supported Google product
 */

"use strict";

const fs = require("fs");
const path = require("path");

const MAX_NON_SEED_USERS = 1000;
const MAX_IFRAME_USERS = 1000;
const SEED_PATH = path.join(__dirname, "..", ".data", "db.json");

const clone = (value) =>
  value === undefined ? undefined : JSON.parse(JSON.stringify(value));

function loadSeedUsers(role) {
  if (!fs.existsSync(SEED_PATH)) {
    return [];
  }
  const parsed = JSON.parse(fs.readFileSync(SEED_PATH, "utf8"));
  const roleUsers = parsed && Array.isArray(parsed[role]) ? parsed[role] : [];
  return roleUsers;
}

function createUserStore(role) {
  const seedUsers = new Map();
  const dynamicUsers = new Map();
  const iframeUsers = new Map();

  for (const seed of loadSeedUsers(role)) {
    if (seed && typeof seed.username === "string") {
      seedUsers.set(seed.username, clone(seed));
    }
  }

  const getUser = (username) => {
    if (typeof username !== "string") {
      return undefined;
    }
    if (seedUsers.has(username)) {
      return clone(seedUsers.get(username));
    }
    if (dynamicUsers.has(username)) {
      const user = dynamicUsers.get(username);
      // Refresh LRU ordering.
      dynamicUsers.delete(username);
      dynamicUsers.set(username, user);
      return clone(user);
    }
    return undefined;
  };

  const getUserById = (id) => {
    if (typeof id !== "string") {
      return undefined;
    }
    for (const user of seedUsers.values()) {
      if (user.id === id) {
        return clone(user);
      }
    }
    for (const user of dynamicUsers.values()) {
      if (user.id === id) {
        return clone(user);
      }
    }
    return undefined;
  };

  const saveUser = (user) => {
    const plain = clone(user);
    if (seedUsers.has(plain.username)) {
      seedUsers.set(plain.username, plain);
      return;
    }
    if (dynamicUsers.has(plain.username)) {
      dynamicUsers.delete(plain.username);
    } else if (dynamicUsers.size >= MAX_NON_SEED_USERS) {
      const oldestKey = dynamicUsers.keys().next().value;
      dynamicUsers.delete(oldestKey);
    }
    dynamicUsers.set(plain.username, plain);
  };

  const getOrCreateIframeUser = ({ user_id, username = "", name = "", picture = "" }) => {
    if (iframeUsers.has(user_id)) {
      const existing = iframeUsers.get(user_id);
      iframeUsers.delete(user_id);
      iframeUsers.set(user_id, existing);
      return clone(existing);
    }
    if (iframeUsers.size >= MAX_IFRAME_USERS) {
      const oldestKey = iframeUsers.keys().next().value;
      iframeUsers.delete(oldestKey);
    }
    const created = { user_id, username, name, picture };
    iframeUsers.set(user_id, created);
    return clone(created);
  };

  return Object.freeze({
    getUser,
    getUserById,
    saveUser,
    getOrCreateIframeUser,
  });
}

module.exports = {
  MAX_NON_SEED_USERS,
  MAX_IFRAME_USERS,
  createUserStore,
};
