/** Identify the exact MR to which a pipeline result belongs. */
export function ciContext(ci) {
  if (!ci.gitlab_project_id && !ci.mr_id && !ci.pipeline_id) return 'Chưa xác định project và MR';
  const project = ci.gitlab_project_id ? `Project ${ci.gitlab_project_id}` : 'Chưa xác định project';
  const mr = ci.mr_id ? `MR !${ci.mr_id}` : 'Chưa xác định MR';
  return [project, mr, ci.pipeline_id ? `Pipeline #${ci.pipeline_id}` : null].filter(Boolean).join(' · ');
}
