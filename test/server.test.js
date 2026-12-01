const test = require('node:test');
const assert = require('node:assert');

test('server.js carga sin errores (sin conectarse a la base)', () => {
    const { app } = require('../server');
    assert.strictEqual(typeof app, 'function');
});
