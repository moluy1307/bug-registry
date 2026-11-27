import {test} from 'node:test';
import assert from 'node:assert/strict';
import {ocrLabel} from '../src/ocr-label.js';

test('review completion never means approved or fixed', () => {
  assert.equal(ocrLabel({state:'completed'}), 'Đã hoàn tất review');
  assert.equal(ocrLabel({state:'failed'}), 'Review thất bại');
  assert.equal(ocrLabel({state:'running'}), 'Đang review');
});
test('unknown and stale evidence remain unknown', () => {
  assert.equal(ocrLabel(null), 'Chưa có dữ liệu review');
  assert.equal(ocrLabel({state:'completed',stale_since:'2026-01-01'}), 'Chưa xác nhận (dữ liệu cũ)');
  assert.equal(ocrLabel({state:'approved'}), 'Chưa xác nhận');
});
