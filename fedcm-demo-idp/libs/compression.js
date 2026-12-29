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

const zlib = require("node:zlib");

const MIN_COMPRESS_BYTES = 512;
const MAX_BUFFER_BYTES = 2 * 1024 * 1024;
const COMPRESSIBLE_RE =
  /^(?:text\/|application\/(?:javascript|json|xml|xhtml\+xml|x-javascript)|image\/svg\+xml)/i;

function selectEncoding(acceptEncoding) {
  if (typeof acceptEncoding !== "string" || acceptEncoding.trim() === "") {
    return null;
  }

  let brQ = 0;
  let gzipQ = 0;

  for (const part of acceptEncoding.split(",")) {
    const [rawName, ...params] = part.split(";");
    const name = rawName.trim().toLowerCase();
    if (name !== "br" && name !== "gzip") {
      continue;
    }

    let q = 1;
    for (const param of params) {
      const eqIdx = param.indexOf("=");
      if (eqIdx <= 0) {
        continue;
      }
      if (param.slice(0, eqIdx).trim().toLowerCase() === "q") {
        const parsed = Number(param.slice(eqIdx + 1).trim());
        q = Number.isFinite(parsed) ? parsed : 0;
        break;
      }
    }

    if (name === "br") {
      brQ = Math.max(brQ, q);
    } else if (name === "gzip") {
      gzipQ = Math.max(gzipQ, q);
    }
  }

  if (brQ > 0 && brQ >= gzipQ) {
    return "br";
  }
  if (gzipQ > 0) {
    return "gzip";
  }
  return null;
}

function isCompressible(contentType) {
  if (typeof contentType !== "string") {
    return false;
  }
  return COMPRESSIBLE_RE.test(contentType.split(";")[0].trim());
}

function createCompressionMiddleware() {
  return (req, res, next) => {
    const isHead = req.method === "HEAD";
    const encoding = isHead
      ? null
      : selectEncoding(req.headers["accept-encoding"]);
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);

    let mode = null;
    let chunks = [];
    let totalLength = 0;

    const decideMode = () => {
      if (mode !== null) {
        return mode;
      }
      const status = res.statusCode;
      const contentType = res.getHeader("Content-Type");
      const compressible = isCompressible(contentType);

      if (compressible && !res.headersSent) {
        res.vary("Accept-Encoding");
      }

      const alreadyEncoded = res.getHeader("Content-Encoding");
      const cacheControl = String(res.getHeader("Cache-Control") || "");
      const contentLength = Number(res.getHeader("Content-Length"));

      if (
        isHead ||
        !encoding ||
        res.headersSent ||
        status < 200 ||
        status === 204 ||
        status === 206 ||
        status === 304 ||
        alreadyEncoded ||
        /\bno-transform\b/i.test(cacheControl) ||
        !compressible ||
        (Number.isFinite(contentLength) &&
          contentLength > 0 &&
          contentLength < MIN_COMPRESS_BYTES)
      ) {
        mode = "pass";
      } else {
        mode = "buffer";
      }
      return mode;
    };

    const flushPass = () => {
      mode = "pass";
      for (const chunk of chunks) {
        origWrite(chunk);
      }
      chunks = [];
    };

    res.write = (chunk, enc, cb) => {
      if (decideMode() === "pass") {
        return origWrite(chunk, enc, cb);
      }
      if (typeof enc === "function") {
        cb = enc;
        enc = undefined;
      }
      if (chunk !== undefined && chunk !== null) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, enc);
        totalLength += buf.length;
        chunks.push(buf);
        if (totalLength > MAX_BUFFER_BYTES) {
          flushPass();
          if (typeof cb === "function") {
            cb();
          }
          return true;
        }
      }
      if (typeof cb === "function") {
        cb();
      }
      return true;
    };

    res.end = (chunk, enc, cb) => {
      if (typeof chunk === "function") {
        cb = chunk;
        chunk = undefined;
        enc = undefined;
      } else if (typeof enc === "function") {
        cb = enc;
        enc = undefined;
      }

      if (decideMode() === "pass") {
        return origEnd(chunk, enc, cb);
      }

      if (chunk !== undefined && chunk !== null) {
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk, enc);
        totalLength += buf.length;
        chunks.push(buf);
      }

      const body =
        chunks.length === 1 ? chunks[0] : Buffer.concat(chunks, totalLength);
      chunks = [];

      if (body.length < MIN_COMPRESS_BYTES) {
        return cb ? origEnd(body, cb) : origEnd(body);
      }

      const compressed =
        encoding === "br"
          ? zlib.brotliCompressSync(body, {
              params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 },
            })
          : zlib.gzipSync(body);

      if (compressed.length >= body.length) {
        return cb ? origEnd(body, cb) : origEnd(body);
      }

      res.setHeader("Content-Encoding", encoding);
      res.setHeader("Content-Length", String(compressed.length));
      res.removeHeader("Accept-Ranges");

      const etag = res.getHeader("ETag");
      if (typeof etag === "string" && !etag.startsWith("W/")) {
        res.setHeader("ETag", `W/${etag}`);
      }

      return cb ? origEnd(compressed, cb) : origEnd(compressed);
    };

    return next();
  };
}

module.exports = { createCompressionMiddleware };
