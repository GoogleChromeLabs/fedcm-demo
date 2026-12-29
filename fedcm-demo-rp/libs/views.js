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

const fs = require("node:fs");
const path = require("node:path");
const Handlebars = require("handlebars");

/**
 * Minimal cached Handlebars view engine with shared layout support.
 */
function createViewEngine(viewsDir) {
  const cache = new Map();
  const layoutPath = path.join(viewsDir, "layout.html");

  const compile = (filePath) => {
    if (!cache.has(filePath)) {
      const source = fs.readFileSync(filePath, "utf8");
      cache.set(filePath, Handlebars.compile(source));
    }
    return cache.get(filePath);
  };

  return (filePath, options, callback) => {
    try {
      const body = compile(filePath)(options);
      if (options.layout === false) {
        return callback(null, body);
      }
      const html = compile(layoutPath)({ ...options, body });
      return callback(null, html);
    } catch (err) {
      return callback(err);
    }
  };
}

module.exports = { createViewEngine };
