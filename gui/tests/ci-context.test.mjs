import test from 'node:test';
import assert from 'node:assert/strict';
import {ciContext} from '../src/ci-context.js';

test('attributes a CI result to its project, MR and pipeline', () => {
  assert.equal(ciContext({gitlab_project_id:'lab-app',mr_id:'8',pipeline_id:'48'}), 'Project lab-app · MR !8 · Pipeline #48');
});
test('never implies a missing association is known', () => {
  assert.equal(ciContext({}), 'Chưa xác định project và MR');
  assert.equal(ciContext({gitlab_project_id:'1'}), 'Project 1 · Chưa xác định MR');
  assert.equal(ciContext({mr_id:'1'}), 'Chưa xác định project · MR !1');
});
