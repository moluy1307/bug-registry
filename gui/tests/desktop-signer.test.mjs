import {test} from 'node:test';
import assert from 'node:assert/strict';
import {createDesktopSigner} from '../src/desktop-signer.js';

function fixture() {
  let listener, last;
  const parent = {postMessage(message, origin) {last = {message, origin};}};
  const host = {parent, addEventListener(type, fn) {listener = fn;},
    removeEventListener() {}, crypto: {randomUUID: () => 'request-1'}};
  return {host, parent, get last() {return last;}, emit(event) {listener(event);}};
}
test('accepts only a matching reply from the configured parent and origin', async () => {
  const f = fixture(); const signer = createDesktopSigner(f.host, 'https://buzz.example', 100);
  const request = signer.getPublicKey();
  assert.equal(f.last.origin, 'https://buzz.example');
  f.emit({source: {}, origin:'https://buzz.example', data:{type:'registry-signer-result',id:'request-1',result:'wrong'}});
  f.emit({source:f.parent,origin:'https://evil.example',data:{type:'registry-signer-result',id:'request-1',result:'wrong'}});
  f.emit({source:f.parent,origin:'https://buzz.example',data:{type:'registry-signer-result',id:'request-1',result:'valid'}});
  assert.equal(await request, 'valid');
});
test('rejects untrusted origins and fails closed when parent does not respond', async () => {
  const f = fixture();
  assert.equal(createDesktopSigner(f.host, 'https://example.com/path', 5), null);
  const signer = createDesktopSigner(f.host, 'https://buzz.example', 5);
  await assert.rejects(signer.getPublicKey(), /không phản hồi/);
});
test('accepts the exact Tauri origin used by the desktop webview', () => {
  const f = fixture();
  assert.ok(createDesktopSigner(f.host, 'tauri://localhost', 5));
  assert.equal(createDesktopSigner(f.host, 'tauri://localhost/other', 5), null);
});
