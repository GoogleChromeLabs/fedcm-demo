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

const session = require("express-session");

class MemorySessionStore extends session.Store {
  constructor({
    maxSessions = 2000,
    defaultTtlMs = 24 * 60 * 60 * 1000,
  } = {}) {
    super();
    this.maxSessions = maxSessions;
    this.defaultTtlMs = defaultTtlMs;
    this.sessions = new Map();
  }

  _getExpiresAt(sess) {
    if (sess && sess.cookie) {
      if (sess.cookie.expires) {
        const ts = new Date(sess.cookie.expires).getTime();
        if (Number.isFinite(ts)) {
          return ts;
        }
      }
      if (typeof sess.cookie.maxAge === "number") {
        return Date.now() + sess.cookie.maxAge;
      }
    }
    return Date.now() + this.defaultTtlMs;
  }

  _purgeExpired(now = Date.now()) {
    for (const [sid, entry] of this.sessions) {
      if (entry.expiresAt <= now) {
        this.sessions.delete(sid);
      }
    }
  }

  get(sid, callback) {
    const entry = this.sessions.get(sid);
    if (!entry) {
      return callback(null, null);
    }
    if (entry.expiresAt <= Date.now()) {
      this.sessions.delete(sid);
      return callback(null, null);
    }
    this.sessions.delete(sid);
    this.sessions.set(sid, entry);
    try {
      return callback(null, JSON.parse(entry.data));
    } catch (err) {
      this.sessions.delete(sid);
      return callback(err);
    }
  }

  set(sid, sess, callback) {
    const now = Date.now();
    const expiresAt = this._getExpiresAt(sess);
    this.sessions.delete(sid);
    if (this.sessions.size >= this.maxSessions) {
      this._purgeExpired(now);
      while (this.sessions.size >= this.maxSessions) {
        const oldestSid = this.sessions.keys().next().value;
        this.sessions.delete(oldestSid);
      }
    }
    this.sessions.set(sid, { data: JSON.stringify(sess), expiresAt });
    return callback(null);
  }

  destroy(sid, callback) {
    this.sessions.delete(sid);
    return callback(null);
  }

  touch(sid, sess, callback) {
    const entry = this.sessions.get(sid);
    if (entry) {
      entry.expiresAt = this._getExpiresAt(sess);
      this.sessions.delete(sid);
      this.sessions.set(sid, entry);
    }
    return callback(null);
  }
}

module.exports = { MemorySessionStore };
