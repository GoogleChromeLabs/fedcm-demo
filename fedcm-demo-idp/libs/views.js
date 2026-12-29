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

const fs = require("node:fs");
const path = require("node:path");
const Handlebars = require("handlebars");

function createViewEngine(viewsDir) {
  const templateCache = new Map();
  const defaultLayoutPath = path.join(viewsDir, "layout.html");

  const getCompiled = (filePath) => {
    let compiled = templateCache.get(filePath);
    if (!compiled) {
      const source = fs.readFileSync(filePath, "utf8");
      compiled = Handlebars.compile(source);
      templateCache.set(filePath, compiled);
    }
    return compiled;
  };

  return (filePath, options, callback) => {
    try {
      const template = getCompiled(filePath);
      const rendered = template(options);

      if (options.layout === false) {
        return callback(null, rendered);
      }

      const layoutPath =
        typeof options.layout === "string"
          ? path.join(viewsDir, options.layout)
          : defaultLayoutPath;

      const layoutTemplate = getCompiled(layoutPath);
      const html = layoutTemplate({ ...options, body: rendered });
      return callback(null, html);
    } catch (err) {
      return callback(err);
    }
  };
}

module.exports = { createViewEngine };
