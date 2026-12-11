'use strict';
const { buildNativeLoader } = require('./build');

const IDENT = /^[A-Za-z_][A-Za-z0-9_]*$/;

function buildNativeLogic(payloadSource, logicC, exports, outJs, opts = {}) {
  if (!exports || !exports.length) throw new Error('native-logic tier needs at least one exported function');
  for (const name of exports) if (!IDENT.test(name)) throw new Error(`invalid C function name: ${name}`);
  const alias = opts.alias || 'obsorNative';
  if (!IDENT.test(alias)) throw new Error(`invalid alias: ${alias}`);

  const extraAttach = exports.map((n) =>
    `        { napi_value fn; napi_create_function(env, "${n}", NAPI_AUTO_LENGTH, ${n}, NULL, &fn); ` +
    `napi_set_named_property(env, native_obj, "${n}", fn); }`
  ).join('\n');

  return buildNativeLoader(payloadSource, outJs, {
    ...opts, extraFuncs: logicC, extraAttach, alias,
  });
}

module.exports = { buildNativeLogic };
