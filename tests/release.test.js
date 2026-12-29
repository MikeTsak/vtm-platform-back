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
  expect(r.tagRelease(dir, '1.0.10')).toMatchObject({ tag: 'v1.0.10', isNew: true, changes: ['first'] });
  // package.json already says 1.0.11: that deploy never finished.
  expect(r.nextVersion(dir, '1.0.11')).toBe('1.0.11');
  expect(r.nextVersion(dir, '1.0.11', 'minor')).toBe('1.1.0');
  expect(r.nextVersion(dir, '1.0.11', 'major')).toBe('2.0.0');
  // A higher number set by hand wins.
  expect(r.nextVersion(dir, '1.3.0')).toBe('1.3.0');
  expect(r.nextVersion(dir, '1.0.9')).toBe('1.0.11');
  expect(() => r.nextVersion(dir, '1.0.11', 'minr')).toThrow(/minr/);
});

it('lists uncommitted and new files, but not the ones the deploy writes', () => {
  write('package.json', 'bumped');
  write('νέο αρχείο.js', 'x');
  expect(r.uncommitted(dir)).toHaveLength(2);
  expect(r.uncommitted(dir, ['package.json'])).toHaveLength(1);
  fs.rmSync(path.join(dir, 'νέο αρχείο.js'));
});

it('commits only the release files, and tags with the changes since the last one', () => {
  git('checkout', '--', '.');
  commit('a.js', 'fix: a');
  commit('b.js', 'feat: b');
  write('package.json', '1.0.11');
  write('other.js', 'not mine');
  r.commitRelease(dir, '1.0.11', ['package.json']);
  expect(r.uncommitted(dir)).toEqual(['other.js']);
  r.commitRelease(dir, '1.0.11', ['package.json']); // a retry: nothing left to commit
  expect(git('log', '-1', '--format=%s')).toBe('chore: release v1.0.11');
  expect(git('rev-parse', 'HEAD').startsWith(r.headCommit(dir))).toBe(true);

  expect(r.tagRelease(dir, '1.0.11').changes).toEqual(['feat: b', 'fix: a']);
  expect(git('tag', '-l', '--format=%(contents:body)', 'v1.0.11')).toBe('- feat: b\n- fix: a');
  expect(r.tagRelease(dir, '1.0.11').isNew).toBe(false);
  expect(r.lastTag(dir)).toBe('v1.0.11');
});
