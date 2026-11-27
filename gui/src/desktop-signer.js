/** A bounded request/reply bridge. The desktop host independently restricts signatures. */
export function createDesktopSigner(host, origin, timeout = 15000) {
  try {
    const parsed = new URL(origin);
    const exactTauri = origin === 'tauri://localhost';
    if ((!exactTauri && (!['https:', 'http:'].includes(parsed.protocol) || parsed.origin !== origin)) ||
        parsed.username || parsed.password || (!exactTauri && parsed.pathname !== '/') || parsed.search || parsed.hash || host.parent === host) return null;
  } catch { return null; }
  function request(method, event) {
    return new Promise((resolve, reject) => {
      const id = host.crypto.randomUUID();
      let timer;
      const cleanup = () => { clearTimeout(timer); host.removeEventListener('message', receive); };
      const receive = response => {
        if (response.source !== host.parent || response.origin !== origin ||
            response.data?.type !== 'registry-signer-result' || response.data?.id !== id) return;
        cleanup();
        if (response.data.error) reject(new Error('Buzz không thể ký yêu cầu.'));
        else resolve(response.data.result);
      };
      host.addEventListener('message', receive);
      timer = setTimeout(() => { cleanup(); reject(new Error('Buzz không phản hồi yêu cầu xác thực.')); }, timeout);
      host.parent.postMessage({type:'registry-signer', id, method, ...(event ? {event} : {})}, origin);
    });
  }
  return {getPublicKey: () => request('getPublicKey'), signEvent: event => request('signEvent', event)};
}
