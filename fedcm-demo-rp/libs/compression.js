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

"use strict";

const zlib = require("node:zlib");

const DEFAULT_MIN_SIZE = 512;
const COMPRESSIBLE_RE =
  /^(?:text\/|application\/(?:javascript|json|xml|xhtml\+xml)|image\/svg\+xml)|\+(?:json|xml)\b/i;

function chooseEncoding(acceptEncoding) {
  if (typeof acceptEncoding !== "string" || !acceptEncoding) return null;
  let brQ = 0;
  let gzipQ = 0;
  for (const part of acceptEncoding.split(",")) {
    const [rawName, ...params] = part.trim().toLowerCase().split(";");
    const name = rawName.trim();
    if (name !== "br" && name !== "gzip") continue;
    let q = 1;
    for (const p of params) {
      const [k, v] = p.trim().split("=");
      if (k === "q") {
        const parsed = Number(v);
        q = Number.isFinite(parsed) && parsed >= 0 ? parsed : 0;
      }
    }
    if (name === "br" && q > brQ) brQ = q;
    if (name === "gzip" && q > gzipQ) gzipQ = q;
  }
  if (brQ === 0 && gzipQ === 0) return null;
  return brQ >= gzipQ ? "br" : "gzip";
}

function isCompressible(res) {
  if (
    res.statusCode < 200 ||
    res.statusCode === 204 ||
    res.statusCode === 304 ||
    res.getHeader("Content-Encoding")
  ) {
    return false;
  }
  const cacheControl = String(res.getHeader("Cache-Control") || "");
  if (/\bno-transform\b/i.test(cacheControl)) return false;
  const contentType = String(res.getHeader("Content-Type") || "");
  return COMPRESSIBLE_RE.test(contentType.split(";")[0].trim());
}

function toBuffer(chunk, encoding) {
  if (Buffer.isBuffer(chunk)) return chunk;
  if (typeof chunk === "string") return Buffer.from(chunk, encoding || "utf8");
  return Buffer.from(chunk);
}

/**
 * Lightweight native node:zlib Brotli/gzip compression middleware.
 */
function createCompression({ minSize = DEFAULT_MIN_SIZE } = {}) {
  return (req, res, next) => {
    if (req.method === "HEAD" || req.headers.range) {
      return next();
    }

    const chosen = chooseEncoding(req.headers["accept-encoding"]);
    const origWrite = res.write.bind(res);
    const origEnd = res.end.bind(res);
    const origWriteHead = res.writeHead.bind(res);

    let chunks = [];
    let bypass = false;
    let ended = false;
    let pendingStatusMessage;

    const flushBypass = () => {
      bypass = true;
      if (pendingStatusMessage !== undefined) {
        origWriteHead(res.statusCode, pendingStatusMessage);
      }
      for (const c of chunks) {
        origWrite(c);
      }
      chunks = [];
    };

    res.writeHead = function writeHead(statusCode, statusMessage, headers) {
      if (bypass || res.headersSent) {
        return origWriteHead(statusCode, statusMessage, headers);
      }
      res.statusCode = statusCode;
      let hdrs = headers;
      if (typeof statusMessage === "object" && statusMessage !== null) {
        hdrs = statusMessage;
      } else if (typeof statusMessage === "string") {
        pendingStatusMessage = statusMessage;
      }
      if (hdrs) {
        for (const [k, v] of Object.entries(hdrs)) {
          if (v !== undefined) res.setHeader(k, v);
        }
      }
      return res;
    };

    res.write = function write(chunk, encoding, cb) {
      if (typeof encoding === "function") {
        cb = encoding;
        encoding = undefined;
      }
      if (bypass || res.headersSent) {
        return origWrite(chunk, encoding, cb);
      }
      if (chunks.length === 0 && !isCompressible(res)) {
        flushBypass();
        return origWrite(chunk, encoding, cb);
      }
      if (chunk !== undefined && chunk !== null) {
        chunks.push(toBuffer(chunk, encoding));
      }
      cb?.();
      return true;
    };

    res.end = function end(chunk, encoding, cb) {
      if (typeof chunk === "function") {
        cb = chunk;
        chunk = undefined;
        encoding = undefined;
      } else if (typeof encoding === "function") {
        cb = encoding;
        encoding = undefined;
      }
      if (bypass || res.headersSent) {
        return origEnd(chunk, encoding, cb);
      }
      if (ended) return res;
      ended = true;

      if (chunk !== undefined && chunk !== null) {
        chunks.push(toBuffer(chunk, encoding));
      }

      const compressible = isCompressible(res);
      if (compressible) {
        res.vary("Accept-Encoding");
      }

      const body = chunks.length === 1 ? chunks[0] : Buffer.concat(chunks);
      chunks = [];

      const sendRaw = () => {
        bypass = true;
        if (pendingStatusMessage !== undefined) {
          origWriteHead(res.statusCode, pendingStatusMessage);
        }
        return body.length > 0 ? origEnd(body, cb) : origEnd(cb);
      };

      if (!compressible || !chosen || body.length < minSize) {
        return sendRaw();
      }

      const finish = (err, compressed) => {
        if (res.destroyed) return;
        if (err) {
          sendRaw();
          return;
        }
        res.setHeader("Content-Encoding", chosen);
        res.setHeader("Content-Length", compressed.length);
        res.removeHeader("Accept-Ranges");
        const etag = res.getHeader("ETag");
        if (typeof etag === "string" && !etag.startsWith("W/")) {
          res.setHeader("ETag", `W/${etag}`);
        }
        bypass = true;
        if (pendingStatusMessage !== undefined) {
          origWriteHead(res.statusCode, pendingStatusMessage);
        }
        origEnd(compressed, cb);
      };

      if (chosen === "br") {
        zlib.brotliCompress(
          body,
          { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: 4 } },
          finish,
        );
      } else {
        zlib.gzip(body, finish);
      }
      return res;
    };

    return next();
  };
}

module.exports = { createCompression };
