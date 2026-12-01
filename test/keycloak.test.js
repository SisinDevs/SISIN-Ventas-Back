const test = require('node:test');
const assert = require('node:assert');
const { resolveRole, isDni } = require('../lib/keycloak');

test('rol: exige el grupo acceso-ventas y elige el de más permisos', () => {
    const tok = (groups, roles) => ({ groups, resource_access: { ventas: { roles } } });
    assert.strictEqual(resolveRole(tok(['acceso-ventas'], ['vendedor', 'admin'])), 'admin');
    assert.strictEqual(resolveRole(tok(['acceso-ventas'], ['admin', 'soporte'])), 'soporte');
    assert.strictEqual(resolveRole(tok(['acceso-ventas'], ['soporte'])), 'soporte');
    assert.strictEqual(resolveRole(tok(['acceso-track'], ['admin'])), null);
    assert.strictEqual(resolveRole(tok(['acceso-ventas'], ['otro'])), null);
    assert.strictEqual(resolveRole({}), null);
});

test('dni', () => {
    assert.ok(isDni('30123456'));
    assert.ok(!isDni('admin'));
});
