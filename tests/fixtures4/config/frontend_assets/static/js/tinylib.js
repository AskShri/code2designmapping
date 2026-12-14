// tinylib v1.0.0 (vendored UMD build of a third-party library)
(function (global, factory) {
typeof exports === 'object' && typeof module !== 'undefined' ? factory(exports) :
typeof define === 'function' && define.amd ? define(['exports'], factory) :
(global = typeof globalThis !== 'undefined' ? globalThis : global || self, factory(global.tinylib = {}));
})(this, (function (exports) {
  function json(input, init) {
    return fetch(input, init).then(function (r) { return r.json(); });
  }
  exports.json = json;
}));
