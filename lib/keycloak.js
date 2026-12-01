// IAM centralizado, mismo patrón que TRACK/RRHH: el acceso se da desde el panel
// de RRHH (grupo `acceso-ventas` + client role del client `ventas`) y la persona
// entra con DNI + su contraseña de siempre. Dormido si KEYCLOAK_ISSUER está vacío.
// El token viene directo de Keycloak por HTTPS como respuesta a nuestro pedido,
// por eso se lee sin verificar firma (no lo manda el navegador).
const ISSUER = (process.env.KEYCLOAK_ISSUER || '').replace(/\/$/, '');
const CLIENT_ID = process.env.KEYCLOAK_VENTAS_CLIENT || 'ventas';
const CLIENT_SECRET = process.env.KEYCLOAK_VENTAS_CLIENT_SECRET;
const GROUP = 'acceso-ventas';
// Si el token trae varios roles, gana el de más permisos.
const ROLE_PRECEDENCE = ['admin', 'soporte', 'vendedor'];

const enabled = () => !!ISSUER;
const isDni = (s) => /^\d{7,10}$/.test(String(s));

function resolveRole(payload) {
    const groups = Array.isArray(payload?.groups) ? payload.groups : [];
    if (!groups.includes(GROUP)) return null;
    const roles = payload?.resource_access?.[CLIENT_ID]?.roles ?? [];
    return ROLE_PRECEDENCE.find((r) => roles.includes(r)) ?? null;
}

// { role, refreshToken, name } | { rejected: true } | null (Keycloak caído)
async function token(params) {
    const body = new URLSearchParams({ client_id: CLIENT_ID, ...params });
    if (CLIENT_SECRET) body.set('client_secret', CLIENT_SECRET);
    try {
        const res = await fetch(`${ISSUER}/protocol/openid-connect/token`, {
            method: 'POST', headers: { 'Content-Type': 'application/x-www-form-urlencoded' }, body,
            signal: AbortSignal.timeout(8000)
        });
        if (!res.ok) return { rejected: true };
        const data = await res.json();
        const payload = JSON.parse(Buffer.from(data.access_token.split('.')[1], 'base64url').toString('utf8'));
        const role = resolveRole(payload);
        if (!role) return { rejected: true };
        const name = [payload.given_name, payload.family_name].filter(Boolean).join(' ') || null;
        return { role, refreshToken: data.refresh_token, name };
    } catch (err) {
        console.warn(`[Keycloak] inalcanzable: ${err.message}`);
        return null;
    }
}

const login = (dni, password) => token({ grant_type: 'password', username: dni, password, scope: 'openid' });
const refresh = (refreshToken) => token({ grant_type: 'refresh_token', refresh_token: refreshToken });

module.exports = { enabled, isDni, resolveRole, login, refresh };
