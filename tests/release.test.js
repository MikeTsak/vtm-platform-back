// tests/release.test.js — version numbers and Git tags made by the deploy
// scripts (scripts/release.mjs), against a throwaway repository.
const { execFileSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

let r, dir;
const git = (...args) => execFileSync('git', args, { cwd: dir, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim();
const write = (file, text) => fs.writeFileSync(path.join(dir, file), text);
const commit = (file, message) => { write(file, message); git('add', '-A'); git('commit', '-m', message); };

beforeAll(async () => {
  r = await import('../scripts/release.mjs');
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'release-'));
  git('init', '-q');
  for (const [k, v] of [['user.name', 'Test'], ['user.email', 'test@example.test'], ['commit.gpgsign', 'false'], ['tag.gpgsign', 'false']]) git('config', k, v);
  commit('package.json', 'first');
});
afterAll(() => fs.rmSync(dir, { recursive: true, force: true }));

it('starts from package.json while there is no tag', () => {
  expect(r.nextVersion(dir, '1.0.9')).toBe('1.0.10');
});

it('counts from the last tag, so a failed deploy does not use up a number', () => {
  expect(r.tagRelease(dir, '1.0.9')).toEqual({ tag: 'v1.0.9', isNew: true });
  expect(r.nextVersion(dir, '1.0.0')).toBe('1.0.10');
  expect(r.nextVersion(dir, '1.0.0')).toBe('1.0.10');
  expect(r.nextVersion(dir, '1.0.0', 'minor')).toBe('1.1.0');
  expect(r.nextVersion(dir, '1.0.0', 'major')).toBe('2.0.0');
  // A higher number set by hand wins.
  expect(r.nextVersion(dir, '1.3.0')).toBe('1.3.0');
  expect(() => r.nextVersion(dir, '1.0.0', 'minr')).toThrow(/minr/);
});

it('tags the last commit with the changes since the last tag', () => {
  commit('a.js', 'fix: a');
  commit('b.js', 'feat: b');
  expect(r.tagRelease(dir, '1.0.10', r.headCommit(dir)).isNew).toBe(true);
  expect(git('tag', '-l', '--format=%(contents:body)', 'v1.0.10')).toBe('- feat: b\n- fix: a');
  expect(r.tagRelease(dir, '1.0.10').isNew).toBe(false);
});

it('deploys again without a new commit: next number, same commit, nothing committed', () => {
  const head = git('rev-parse', 'HEAD');
  write('a.js', 'not committed');
  expect(r.lastTag(dir)).toBe('v1.0.10'); // not v1.0.9, which sorts after it as text
  expect(r.nextVersion(dir, '1.0.0')).toBe('1.0.11');
  r.tagRelease(dir, '1.0.11', r.headCommit(dir));
  expect(r.lastTag(dir)).toBe('v1.0.11'); // two tags on one commit: the higher one
  expect(r.nextVersion(dir, '1.0.0')).toBe('1.0.12');
  expect(git('rev-parse', 'HEAD')).toBe(head);
  expect(git('rev-parse', 'v1.0.11^{commit}')).toBe(head);
  expect(git('status', '--porcelain')).toBe('M a.js');
});
