// Reference side of scripts/schema_differential.py: validate cases with Ajv (draft-07 mode).
// usage: node schema_differential_ajv.cjs <path-to-node_modules-containing-ajv> <cases.json>
// Prints one JSON line per case: {"id": ..., "valid": bool|null, "error": str|null}.
"use strict";
const path = require("path");
const fs = require("fs");
const [, , modulesDir, casesPath] = process.argv;
const Ajv = require(path.join(modulesDir, "ajv")).default;
const cases = JSON.parse(fs.readFileSync(casesPath, "utf8"));
const cache = new Map();
function compile(c) {
  const key = c.schema_key;
  if (cache.has(key)) return cache.get(key);
  // strict:false = do not reject unknown keywords/formats (draft-07 treats them as annotations);
  // validateFormats:false = 'format' is an annotation, same default as python-jsonschema and jsonschema_lite.
  const ajv = new Ajv({ strict: false, validateFormats: false, allErrors: false, unicodeRegExp: true });
  for (const [name, doc] of Object.entries(c.siblings || {})) ajv.addSchema(doc, doc.$id ? undefined : name);
  const v = ajv.compile(c.schema);
  cache.set(key, v);
  return v;
}
for (const c of cases) {
  try {
    const v = compile(c);
    process.stdout.write(JSON.stringify({ id: c.id, valid: v(c.instance), error: null }) + "\n");
  } catch (e) {
    process.stdout.write(JSON.stringify({ id: c.id, valid: null, error: String(e.message).slice(0, 200) }) + "\n");
  }
}
