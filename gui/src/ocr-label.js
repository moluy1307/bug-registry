/** A completed review run is evidence of completion, never approval or a fix. */
export function ocrLabel(review) {
  if (!review) return 'Chưa có dữ liệu review';
  if (review.stale_since) return 'Chưa xác nhận (dữ liệu cũ)';
  return ({completed:'Đã hoàn tất review',running:'Đang review',failed:'Review thất bại'})[review.state] || 'Chưa xác nhận';
}
