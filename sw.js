// Le chiffrement du Storybook scellé, le même partout : seal.js le charge dans Node, et il est
// recopié tel quel dans la page d'entrée et dans le service worker. Web Crypto seul
// (globalThis.crypto.subtle, Node 24 et navigateurs), sans dépendance. Une clé AES-256-GCM tirée
// du mot de passe (en NFC) par PBKDF2-SHA-256 ; chaque fichier scellé est son IV de 12 octets, neuf,
// puis le chiffré et son étiquette ; son chemin est la donnée additionnelle, et un fichier déplacé
// ne s'ouvre plus. Le manifeste (m.bin) porte en tête le sel de la clé : la page d'entrée, en
// cache, ne change pas d'un build à l'autre. La clé est tirée en 32 octets, que la page d'entrée
// remet au worker et qu'il importe en CryptoKey non extractible : WebKit (Safari) perd sans bruit
// une CryptoKey que la page passe au worker par un MessageChannel.
(function (root) {
  'use strict';

  const subtle = root.crypto.subtle;
  const encoder = new TextEncoder();
  const IV_BYTES = 12;
  /** Le sel de la clé, neuf à chaque scellement, en tête de m.bin. */
  const SALT_BYTES = 16;
  /** La clé AES-256 en octets, telle que la page d'entrée la remet au worker. */
  const KEY_BYTES = 32;
  /** OWASP, 2023, pour PBKDF2-HMAC-SHA-256 : une constante, rien qui se lise d'un fichier. */
  const ITERATIONS = 600000;
  /** Le chemin du manifeste, sa donnée additionnelle. */
  const MANIFEST = 'm.bin';
  /** Le nom d'un fichier scellé : tant d'octets tirés au hasard, en hexadécimal. */
  const NAME_BYTES = 16;
  /** Un fichier scellé, par son chemin dans le site : seal.js n'en écrit pas d'autre, le worker
   * n'en lit pas d'autre. */
  const BLOB = new RegExp(`^c/[0-9a-f]{${NAME_BYTES * 2}}\\.bin$`);

  /** L'étiquette ne correspond pas : un autre mot de passe, ou un fichier ouvert sous un autre
   * chemin. Le message ne dit rien de ce qui a été essayé. */
  class WrongPasswordError extends Error {
    constructor() {
      super('Mot de passe incorrect.');
      this.name = 'WrongPasswordError';
    }
  }

  /** Les octets d'un tampon, de ce monde-ci ou d'un autre (Jest, un contexte de vm). */
  function bytesOf(buffer) {
    return ArrayBuffer.isView(buffer)
      ? new Uint8Array(buffer.buffer, buffer.byteOffset, buffer.byteLength)
      : new Uint8Array(buffer);
  }

  /** Les 32 octets de la clé AES-256 du mot de passe. Le mot de passe est pris en NFC : un « é »
   * d'un seul point de code ou d'un « e » et son accent donne la même clé. */
  async function deriveRawKey(password, salt) {
    const secret = encoder.encode(password.normalize('NFC'));
    const material = await subtle.importKey('raw', secret, 'PBKDF2', false, ['deriveBits']);
    const bits = await subtle.deriveBits(
      { name: 'PBKDF2', hash: 'SHA-256', salt: bytesOf(salt), iterations: ITERATIONS },
      material,
      KEY_BYTES * 8,
    );
    return new Uint8Array(bits);
  }

  /** La clé AES-GCM de ces octets, qui ne s'extrait pas, pour ses seuls usages (`encrypt` pour
   * sceller, `decrypt` pour ouvrir). */
  function importRawKey(rawKey, usages) {
    return subtle.importKey('raw', bytesOf(rawKey), 'AES-GCM', false, usages);
  }

  /** Scelle les octets d'un fichier sous son chemin : IV neuf, chiffré, étiquette. */
  async function seal(key, path, bytes) {
    const iv = root.crypto.getRandomValues(new Uint8Array(IV_BYTES));
    const cipher = await subtle.encrypt(
      { name: 'AES-GCM', iv, additionalData: encoder.encode(path) },
      key,
      bytesOf(bytes),
    );
    const out = new Uint8Array(IV_BYTES + cipher.byteLength);
    out.set(iv);
    out.set(new Uint8Array(cipher), IV_BYTES);
    return out;
  }

  /** Ouvre un fichier scellé sous son chemin ; `WrongPasswordError` si l'étiquette échoue. */
  async function open(key, path, sealed) {
    const bytes = bytesOf(sealed);
    try {
      const plain = await subtle.decrypt(
        {
          name: 'AES-GCM',
          iv: bytes.subarray(0, IV_BYTES),
          additionalData: encoder.encode(path),
        },
        key,
        bytes.subarray(IV_BYTES),
      );
      return new Uint8Array(plain);
    } catch (error) {
      if (error && error.name === 'OperationError') throw new WrongPasswordError();
      throw error;
    }
  }

  /** m.bin : le sel de la clé, puis le manifeste scellé sous son chemin. Le sel ne s'authentifie
   * pas à part : altéré, il donne une autre clé, et l'étiquette échoue. */
  async function sealManifest(key, salt, manifest) {
    const sealed = await seal(key, MANIFEST, encoder.encode(JSON.stringify(manifest)));
    const out = new Uint8Array(SALT_BYTES + sealed.byteLength);
    out.set(bytesOf(salt));
    out.set(sealed, SALT_BYTES);
    return out;
  }

  /** Ouvre m.bin au mot de passe : les octets de la clé tirée de son sel, que l'ouverture du
   * manifeste vérifie, et le manifeste ; `WrongPasswordError` si l'étiquette échoue. */
  async function openManifest(password, sealed) {
    const bytes = bytesOf(sealed);
    const rawKey = await deriveRawKey(password, bytes.subarray(0, SALT_BYTES));
    const key = await importRawKey(rawKey, ['decrypt']);
    const plain = await open(key, MANIFEST, bytes.subarray(SALT_BYTES));
    return { rawKey, manifest: JSON.parse(new TextDecoder().decode(plain)) };
  }

  /**
   * Le chemin `sb/...` d'une adresse de la même origine, sous `sb/` de la portée du worker, sans sa
   * requête ; `null` pour tout le reste : la page d'entrée, le worker, le manifeste, les scellés,
   * une autre origine ou un autre préfixe, une adresse illisible, et tout segment vide, `.` ou
   * `..` (encodé compris : le parseur d'adresses résout `..` et `%2e%2e`, pas `..%2F`).
   */
  function pathInScope(scope, url) {
    let base;
    let target;
    try {
      base = new URL(scope);
      target = new URL(url);
    } catch {
      return null;
    }
    const prefix = base.pathname.endsWith('/') ? base.pathname : `${base.pathname}/`;
    if (target.origin !== base.origin || !target.pathname.startsWith(`${prefix}sb/`)) return null;
    let path;
    try {
      path = decodeURIComponent(target.pathname.slice(prefix.length));
    } catch {
      return null;
    }
    const segments = path.split('/');
    if (segments.some((segment) => ['', '.', '..'].includes(segment) || segment.includes('\\'))) {
      return null;
    }
    return path;
  }

  const animaSeal = {
    ITERATIONS,
    SALT_BYTES,
    KEY_BYTES,
    NAME_BYTES,
    BLOB,
    WrongPasswordError,
    deriveRawKey,
    importRawKey,
    seal,
    open,
    sealManifest,
    openManifest,
    pathInScope,
  };
  root.animaSeal = animaSeal;
  if (typeof module === 'object' && module.exports) module.exports = animaSeal;
})(globalThis);

// Le service worker du Storybook scellé ; seal.js le publie avec crypto.js recopié devant lui
// (self.animaSeal). Il ne répond qu'aux fichiers du Storybook, sous sb/ de sa portée, que
// pathInScope reconnaît : il les lit scellés (c/<nom>.bin), les ouvre en mémoire et les sert avec
// leur type ; un fichier qu'il ne sert pas reçoit de lui un 404, et son chemin ne part pas au
// réseau. Tout le reste passe au réseau sans lui. La clé et le manifeste ne vivent qu'en mémoire
// (ni Cache Storage, ni IndexedDB) : il les demande à la page d'entrée qui les tient, par un
// MessageChannel, à chaque page du Storybook qu'il ouvre et quand le navigateur l'a relancé, et
// les oublie quand une page d'entrée s'ouvre ou se recharge. Sans page d'entrée qui les tienne, une
// page du Storybook revient au mot de passe. La page lui remet la clé en octets, qu'il importe
// aussitôt en CryptoKey non extractible, la seule qu'il garde : WebKit (Safari) perd sans bruit
// une CryptoKey passée de la page au worker par un MessageChannel.
(function () {
  'use strict';

  /** Le temps qu'a une page d'entrée pour répondre, avant d'être tenue pour muette. */
  const ASK_MS = 10000;

  const { BLOB, KEY_BYTES, importRawKey, open, pathInScope } = self.animaSeal;
  const scope = new URL(self.registration.scope);

  /** La clé et les fichiers du manifeste, en mémoire seulement ; null sans page qui les tienne. */
  let held = null;
  /** La demande en cours aux pages d'entrée, partagée par les requêtes qui l'attendent ; null quand
   * aucune n'est en cours, ou quand une page d'entrée s'est ouverte depuis. */
  let asking = null;

  /** Une page d'entrée : la racine de la portée, hors de sb/. */
  function isEntry(url) {
    const { origin, pathname } = new URL(url);
    return (
      origin === scope.origin && [scope.pathname, `${scope.pathname}index.html`].includes(pathname)
    );
  }

  /** Ce qu'une page a répondu, s'il a la forme attendue : les 32 octets de la clé et un manifeste.
   * La clé en est importée, non extractible, et les octets ne sont pas gardés ; sinon null. */
  async function heldFrom(answer) {
    const rawKey = answer && answer.rawKey;
    const files = answer && answer.manifest && answer.manifest.files;
    const valid =
      rawKey instanceof Uint8Array &&
      rawKey.byteLength === KEY_BYTES &&
      typeof files === 'object' &&
      files !== null;
    return valid ? { key: await importRawKey(rawKey, ['decrypt']), files } : null;
  }

  /** Demande la clé à une page, par un canal à elle seule ; null si elle ne la tient pas. */
  function ask(client) {
    return new Promise((resolve) => {
      const { port1, port2 } = new MessageChannel();
      const done = (value) => {
        clearTimeout(timer);
        port1.close();
        resolve(value);
      };
      const timer = setTimeout(() => done(null), ASK_MS);
      port1.onmessage = ({ data }) => heldFrom(data).then(done, () => done(null));
      client.postMessage({ type: 'anima-cle' }, [port2]);
    });
  }

  /** Redemande la clé aux pages d'entrée : la première qui la tient la donne ; sinon null. La
   * réponse ne reste en mémoire que si la demande est toujours en cours : une page d'entrée ouverte
   * entre-temps l'a annulée, et une réponse d'avant ne rend pas la clé oubliée. */
  function refresh() {
    if (asking) return asking;
    const request = self.clients
      .matchAll({ type: 'window', includeUncontrolled: true })
      .then((windows) =>
        Promise.any(
          windows
            .filter((client) => isEntry(client.url))
            .map((client) =>
              ask(client).then((found) => found ?? Promise.reject(new Error('sans clé'))),
            ),
        ),
      )
      .catch(() => null)
      .then((found) => {
        if (asking === request) {
          held = found;
          asking = null;
        }
        return found;
      });
    asking = request;
    return request;
  }

  /** Un fichier sous sb/ : déchiffré s'il est au manifeste et nomme un scellé de c/, un 404 du
   * worker sinon. Une page du Storybook redemande toujours la clé, et revient au mot de passe sans
   * page qui la tienne ; un fichier qu'elle charge se sert de celle en mémoire. */
  async function answer(request, path) {
    const navigation = request.mode === 'navigate';
    const state = navigation ? await refresh() : (held ?? (await refresh()));
    if (!state && navigation) return Response.redirect(scope.href, 303);
    const file = state && Object.hasOwn(state.files, path) ? state.files[path] : null;
    if (!file || !BLOB.test(file.blob)) return new Response(null, { status: 404 });
    try {
      const sealed = await fetch(new URL(file.blob, scope));
      if (!sealed.ok) throw new Error(`${file.blob} : ${sealed.status}`);
      const bytes = await open(state.key, path, await sealed.arrayBuffer());
      return new Response(bytes, {
        headers: { 'content-type': file.type, 'cache-control': 'no-store' },
      });
    } catch {
      // Un site publié depuis : la page d'entrée tient la clé d'avant. La recharger suffit, car elle
      // relit m.bin sans cache (no-store) : le sel et le manifeste de la nouvelle publication.
      return new Response(null, { status: 502 });
    }
  }

  self.addEventListener('install', (event) => event.waitUntil(self.skipWaiting()));

  self.addEventListener('fetch', (event) => {
    const { request } = event;
    // Une page d'entrée ouverte ou rechargée ne tient plus la clé : le worker l'oublie aussi, avec
    // la demande en cours, dont la réponse viendrait d'avant.
    if (request.mode === 'navigate' && isEntry(request.url)) {
      held = null;
      asking = null;
    }
    const path = request.method === 'GET' ? pathInScope(scope.href, request.url) : null;
    if (path !== null) event.respondWith(answer(request, path));
  });
})();
