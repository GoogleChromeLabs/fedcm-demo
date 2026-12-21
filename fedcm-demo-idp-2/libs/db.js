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
let db;
const fs = require("fs");
const path = require("path");
const { open } = require("lowdb");

const dataDir = path.join(__dirname, "..", ".data");
if (!fs.existsSync(dataDir)) {
  fs.mkdirSync(dataDir, { recursive: true });
}

const seedPath = path.join(dataDir, "db.json");
const initialData = fs.existsSync(seedPath)
  ? JSON.parse(fs.readFileSync(seedPath, "utf8"))
  : { users: [] };
if (!Array.isArray(initialData.users)) {
  initialData.users = [];
}

db = open(path.join(dataDir, "db.jsonl"), initialData);

const clone = (value) => (value ? JSON.parse(JSON.stringify(value)) : undefined);

const getUser = (username) => {
  return clone(db.data.users.find((user) => user.username === username));
};

const getUserById = (id) => {
  return clone(db.data.users.find((user) => user.id === id));
};

const addUser = (user) => {
  const plainUser = clone(user);
  db.update((draft) => {
    const existing = draft.users.find((u) => u.username === plainUser.username);
    if (existing) {
      Object.assign(existing, plainUser);
    } else {
      draft.users.push(plainUser);
    }
  });
};

const updateCredentials = (username, newCreds) => {
  let updated = false;
  db.update((draft) => {
    const user = draft.users.find((u) => u.username === username);
    if (user) {
      user.credentials = clone(newCreds);
      updated = true;
    }
  });
  return updated;
};

const resetUsers = () => {
  db.update((draft) => {
    draft.users = [];
  });
};

module.exports = {
  getUser,
  getUserById,
  addUser,
  updateCredentials,
  resetUsers,
};
